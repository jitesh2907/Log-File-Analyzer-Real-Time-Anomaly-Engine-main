#pragma once

#include "log_engine/log_record.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>

namespace log_engine {

struct FileIdentity {
    std::uint64_t dev = 0;
    std::uint64_t inode = 0;
    std::uint64_t size = 0;

    bool operator==(const FileIdentity& o) const noexcept {
        return dev == o.dev && inode == o.inode;
    }
    bool operator!=(const FileIdentity& o) const noexcept { return !(*this == o); }
    [[nodiscard]] bool valid() const noexcept { return dev != 0 || inode != 0; }
};

struct BackpressureConfig {
    std::size_t soft_watermark_bytes = 16ULL * 1024ULL * 1024ULL;  // Start adaptive INFO/DEBUG sampling
    std::size_t hard_watermark_bytes = 64ULL * 1024ULL * 1024ULL;  // Drop routine logs / pause producer
    std::size_t sample_rate_at_soft = 4;  // Admit 1 in N routine lines under soft pressure
    std::uint32_t poll_interval_ms = 25;
};

struct TailerStats {
    std::uint64_t lines_read = 0;
    std::uint64_t lines_admitted = 0;
    std::uint64_t lines_sampled_out = 0;
    std::uint64_t lines_backpressure_dropped = 0;
    std::uint64_t rotations_handled = 0;
    std::uint64_t truncations_handled = 0;
    std::uint64_t bytes_drained_from_rotated_inode = 0;
    std::uint64_t bytes_total = 0;
};

/**
 * @brief Adaptive Sampling & Backpressure Gate.
 *
 * Never drops critical ERROR/FATAL/5xx or DEPLOY markers under soft pressure;
 * deterministically samples routine INFO/DEBUG lines above soft_watermark_bytes
 * and applies hard backpressure above hard_watermark_bytes.
 */
class BackpressureController {
public:
    explicit BackpressureController(BackpressureConfig config = {});

    [[nodiscard]] bool should_admit(std::size_t queued_bytes,
                                    const LogRecord& rec,
                                    TailerStats& stats) noexcept;

private:
    BackpressureConfig config_;
    std::uint64_t seq_ = 0;
};

/**
 * @brief Live `tail -f` File-Rotation & Backpressure Engine.
 *
 * Uses OS kernel directory/file notifications (inotify on Linux, kqueue on BSD/macOS,
 * FindFirstChangeNotification / FILE_SHARE_DELETE on Windows) and tracks file identity
 * by inode/FileIndex rather than filename. On log rotation (e.g. app.log -> app.log.1),
 * drains all remaining bytes from the rotated inode before switching to the new file.
 */
class LiveTailer {
public:
    using LineCallback = std::function<void(std::string_view line)>;

    LiveTailer(std::string file_path, BackpressureConfig bp_config = {});
    ~LiveTailer();

    LiveTailer(const LiveTailer&) = delete;
    LiveTailer& operator=(const LiveTailer&) = delete;

    /**
     * @brief Poll/tail until `stop_flag` becomes true (or `max_idle_polls` consecutive idle checks if > 0).
     */
    void run(const LineCallback& on_line,
             const std::atomic<bool>& stop_flag,
             std::size_t max_idle_polls = 0,
             std::atomic<std::size_t>* external_queued_bytes = nullptr);

    /**
     * @brief Perform a single non-blocking drain + rotation check step.
     * @return Number of complete lines emitted in this step.
     */
    std::size_t poll_once(const LineCallback& on_line,
                          std::size_t queued_bytes = 0);

    [[nodiscard]] const TailerStats& stats() const noexcept { return stats_; }
    [[nodiscard]] FileIdentity current_identity() const noexcept { return cur_id_; }
    [[nodiscard]] std::uint64_t current_offset() const noexcept { return cur_offset_; }

private:
    bool open_current_handle();
    void close_current_handle() noexcept;
    std::size_t drain_current_handle(const LineCallback& on_line,
                                     std::size_t queued_bytes,
                                     bool count_as_rotated_drain);
    void init_watcher();
    void close_watcher() noexcept;
    void wait_for_fs_event(std::uint32_t timeout_ms);

    std::string path_;
    std::string dir_path_;
    BackpressureConfig bp_config_;
    BackpressureController bp_ctrl_;
    TailerStats stats_;

    FileIdentity cur_id_{};
    std::uint64_t cur_offset_ = 0;
    std::string partial_line_;

#ifdef _WIN32
    void* file_handle_ = nullptr;   // HANDLE
    void* dir_notify_ = nullptr;    // HANDLE
#else
    int fd_ = -1;
    int watch_fd_ = -1;
    int watch_wd_ = -1;
#endif
};

}  // namespace log_engine
