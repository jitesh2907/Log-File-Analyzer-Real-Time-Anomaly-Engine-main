#include "log_engine/live_tailer.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <poll.h>
#include <sys/inotify.h>
#elif defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#endif
#endif

namespace log_engine {

namespace {

bool stat_path_identity(const std::string& path, FileIdentity& out) noexcept {
#ifdef _WIN32
    HANDLE h = ::CreateFileA(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    const BOOL ok = ::GetFileInformationByHandle(h, &info);
    ::CloseHandle(h);
    if (!ok) return false;
    out.dev = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
    out.inode = (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32) |
                static_cast<std::uint64_t>(info.nFileIndexLow);
    out.size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) |
               static_cast<std::uint64_t>(info.nFileSizeLow);
    return true;
#else
    struct stat st{};
    if (::stat(path.c_str(), &st) != 0) return false;
    out.dev = static_cast<std::uint64_t>(st.st_dev);
    out.inode = static_cast<std::uint64_t>(st.st_ino);
    out.size = static_cast<std::uint64_t>(st.st_size);
    return true;
#endif
}

}  // namespace

BackpressureController::BackpressureController(BackpressureConfig config) : config_(config) {
    if (config_.sample_rate_at_soft == 0) config_.sample_rate_at_soft = 4;
}

bool BackpressureController::should_admit(std::size_t queued_bytes,
                                          const LogRecord& rec,
                                          TailerStats& stats) noexcept {
    ++seq_;
    const bool critical = rec.is_error() || !rec.deploy_marker.empty() ||
                          rec.http_status == 401 || rec.http_status == 403 || rec.http_status == 404;

    if (queued_bytes >= config_.hard_watermark_bytes) {
        if (!critical) {
            ++stats.lines_backpressure_dropped;
            return false;
        }
        // Even under hard backpressure, admit 1 in 2 critical error lines rather than 0 visibility
        if ((seq_ & 1ULL) != 0) {
            ++stats.lines_backpressure_dropped;
            return false;
        }
        ++stats.lines_admitted;
        return true;
    }

    if (queued_bytes >= config_.soft_watermark_bytes && !critical) {
        if ((seq_ % config_.sample_rate_at_soft) != 0) {
            ++stats.lines_sampled_out;
            return false;
        }
    }

    ++stats.lines_admitted;
    return true;
}

LiveTailer::LiveTailer(std::string file_path, BackpressureConfig bp_config)
    : path_(std::move(file_path)),
      bp_config_(bp_config),
      bp_ctrl_(bp_config) {
    std::filesystem::path p(path_);
    dir_path_ = p.has_parent_path() ? p.parent_path().string() : ".";
    if (dir_path_.empty()) dir_path_ = ".";
    open_current_handle();
    init_watcher();
}

LiveTailer::~LiveTailer() {
    close_watcher();
    close_current_handle();
}

bool LiveTailer::open_current_handle() {
    close_current_handle();
#ifdef _WIN32
    HANDLE h = ::CreateFileA(
        path_.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(h, &info)) {
        ::CloseHandle(h);
        return false;
    }
    file_handle_ = h;
    cur_id_.dev = static_cast<std::uint64_t>(info.dwVolumeSerialNumber);
    cur_id_.inode = (static_cast<std::uint64_t>(info.nFileIndexHigh) << 32) |
                    static_cast<std::uint64_t>(info.nFileIndexLow);
    cur_id_.size = (static_cast<std::uint64_t>(info.nFileSizeHigh) << 32) |
                   static_cast<std::uint64_t>(info.nFileSizeLow);
    cur_offset_ = 0;
    return true;
#else
    int fd = ::open(path_.c_str(), O_RDONLY);
    if (fd < 0) return false;
    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return false;
    }
    fd_ = fd;
    cur_id_.dev = static_cast<std::uint64_t>(st.st_dev);
    cur_id_.inode = static_cast<std::uint64_t>(st.st_ino);
    cur_id_.size = static_cast<std::uint64_t>(st.st_size);
    cur_offset_ = 0;
    return true;
#endif
}

void LiveTailer::close_current_handle() noexcept {
#ifdef _WIN32
    if (file_handle_ != nullptr) {
        ::CloseHandle(static_cast<HANDLE>(file_handle_));
        file_handle_ = nullptr;
    }
#else
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
#endif
    cur_id_ = {};
    cur_offset_ = 0;
}

void LiveTailer::init_watcher() {
#ifdef _WIN32
    HANDLE hDir = ::FindFirstChangeNotificationA(
        dir_path_.c_str(),
        FALSE,
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_SIZE | FILE_NOTIFY_CHANGE_LAST_WRITE);
    if (hDir != INVALID_HANDLE_VALUE) {
        dir_notify_ = hDir;
    }
#elif defined(__linux__)
    watch_fd_ = ::inotify_init1(IN_NONBLOCK);
    if (watch_fd_ >= 0) {
        watch_wd_ = ::inotify_add_watch(
            watch_fd_, dir_path_.c_str(),
            IN_MODIFY | IN_MOVE_SELF | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE);
    }
#elif defined(__APPLE__) || defined(__FreeBSD__)
    watch_fd_ = ::kqueue();
#endif
}

void LiveTailer::close_watcher() noexcept {
#ifdef _WIN32
    if (dir_notify_ != nullptr) {
        ::FindCloseChangeNotification(static_cast<HANDLE>(dir_notify_));
        dir_notify_ = nullptr;
    }
#else
    if (watch_fd_ >= 0) {
        ::close(watch_fd_);
        watch_fd_ = -1;
        watch_wd_ = -1;
    }
#endif
}

void LiveTailer::wait_for_fs_event(std::uint32_t timeout_ms) {
#ifdef _WIN32
    if (dir_notify_ != nullptr) {
        const DWORD res = ::WaitForSingleObject(static_cast<HANDLE>(dir_notify_), timeout_ms);
        if (res == WAIT_OBJECT_0) {
            ::FindNextChangeNotification(static_cast<HANDLE>(dir_notify_));
        }
        return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
#elif defined(__linux__)
    if (watch_fd_ >= 0) {
        struct pollfd pfd{};
        pfd.fd = watch_fd_;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, static_cast<int>(timeout_ms)) > 0) {
            char ev_buf[4096];
            while (::read(watch_fd_, ev_buf, sizeof(ev_buf)) > 0) {}
        }
        return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
#else
    std::this_thread::sleep_for(std::chrono::milliseconds(timeout_ms));
#endif
}

std::size_t LiveTailer::drain_current_handle(const LineCallback& on_line,
                                             std::size_t queued_bytes,
                                             bool count_as_rotated_drain) {
    std::size_t emitted = 0;
    std::vector<char> buf(64 * 1024);

    for (;;) {
        std::size_t bytes_read = 0;
#ifdef _WIN32
        if (file_handle_ == nullptr) break;
        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(cur_offset_);
        if (!::SetFilePointerEx(static_cast<HANDLE>(file_handle_), li, nullptr, FILE_BEGIN)) {
            break;
        }
        DWORD dw_read = 0;
        if (!::ReadFile(static_cast<HANDLE>(file_handle_), buf.data(),
                        static_cast<DWORD>(buf.size()), &dw_read, nullptr) ||
            dw_read == 0) {
            break;
        }
        bytes_read = static_cast<std::size_t>(dw_read);
#else
        if (fd_ < 0) break;
        const ssize_t n = ::pread(fd_, buf.data(), buf.size(), static_cast<off_t>(cur_offset_));
        if (n <= 0) break;
        bytes_read = static_cast<std::size_t>(n);
#endif
        cur_offset_ += bytes_read;
        stats_.bytes_total += bytes_read;
        if (count_as_rotated_drain) {
            stats_.bytes_drained_from_rotated_inode += bytes_read;
        }

        partial_line_.append(buf.data(), bytes_read);
        std::size_t start = 0;
        for (;;) {
            const std::size_t nl = partial_line_.find('\n', start);
            if (nl == std::string::npos) break;
            std::size_t len = nl - start;
            if (len > 0 && partial_line_[start + len - 1] == '\r') {
                --len;
            }
            std::string_view line(partial_line_.data() + start, len);
            if (!line.empty()) {
                ++stats_.lines_read;
                const LogRecord rec = parse_log_record(line);
                if (bp_ctrl_.should_admit(queued_bytes, rec, stats_)) {
                    on_line(line);
                    ++emitted;
                }
            }
            start = nl + 1;
        }
        if (start > 0) {
            partial_line_.erase(0, start);
        }
    }

    return emitted;
}

std::size_t LiveTailer::poll_once(const LineCallback& on_line, std::size_t queued_bytes) {
    std::size_t emitted = 0;

    // 1. If we don't have an open handle yet, try opening the path
    if (!cur_id_.valid()) {
        if (!open_current_handle()) {
            return 0;
        }
    }

    // 2. Check current file identity at `path_` to detect rotation or copytruncate
    FileIdentity path_id{};
    const bool path_exists = stat_path_identity(path_, path_id);

    if (path_exists && path_id != cur_id_) {
        // Log rotation detected! Drain 100% of remaining bytes from rotated old inode first!
        emitted += drain_current_handle(on_line, queued_bytes, /*count_as_rotated_drain=*/true);
        if (!partial_line_.empty()) {
            std::string_view rem(partial_line_);
            if (rem.back() == '\r') rem.remove_suffix(1);
            if (!rem.empty()) {
                ++stats_.lines_read;
                const LogRecord rec = parse_log_record(rem);
                if (bp_ctrl_.should_admit(queued_bytes, rec, stats_)) {
                    on_line(rem);
                    ++emitted;
                }
            }
            partial_line_.clear();
        }
        ++stats_.rotations_handled;
        open_current_handle();
    } else if (path_exists && path_id.size < cur_offset_) {
        // Copytruncate detected on same inode
        cur_offset_ = 0;
        partial_line_.clear();
        ++stats_.truncations_handled;
    }

    // 3. Drain newly appended bytes on active inode
    emitted += drain_current_handle(on_line, queued_bytes, /*count_as_rotated_drain=*/false);
    return emitted;
}

void LiveTailer::run(const LineCallback& on_line,
                     const std::atomic<bool>& stop_flag,
                     std::size_t max_idle_polls,
                     std::atomic<std::size_t>* external_queued_bytes) {
    std::size_t idle_polls = 0;
    while (!stop_flag.load(std::memory_order_acquire)) {
        const std::size_t q =
            external_queued_bytes ? external_queued_bytes->load(std::memory_order_relaxed) : 0;
        const std::size_t n = poll_once(on_line, q);
        if (n == 0) {
            ++idle_polls;
            if (max_idle_polls > 0 && idle_polls >= max_idle_polls) {
                break;
            }
            wait_for_fs_event(bp_config_.poll_interval_ms);
        } else {
            idle_polls = 0;
        }
    }
}

}  // namespace log_engine
