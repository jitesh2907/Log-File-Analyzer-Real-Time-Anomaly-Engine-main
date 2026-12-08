#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace log_engine {

/**
 * @brief Cross-platform zero-copy memory-mapped read-only file.
 *
 * Uses POSIX mmap() on Linux/macOS (with MADV_SEQUENTIAL) and
 * CreateFileMapping/MapViewOfFile on Windows (with FILE_FLAG_SEQUENTIAL_SCAN).
 * Exposes std::string_view directly over the kernel page cache without heap copies.
 */
class MappedFile {
public:
    MappedFile() = default;
    ~MappedFile();

    MappedFile(const MappedFile&) = delete;
    MappedFile& operator=(const MappedFile&) = delete;

    MappedFile(MappedFile&& other) noexcept;
    MappedFile& operator=(MappedFile&& other) noexcept;

    /**
     * @brief Map the file at `path` into virtual memory.
     * @throws std::runtime_error on open/stat/map failure.
     */
    void open(const std::string& path);

    /**
     * @brief Unmap the file and release OS handles.
     */
    void close() noexcept;

    [[nodiscard]] const char* data() const noexcept { return data_; }
    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    [[nodiscard]] bool is_open() const noexcept { return is_open_; }
    [[nodiscard]] std::string_view view() const noexcept {
        return data_ ? std::string_view(data_, size_) : std::string_view{};
    }

private:
    const char* data_ = nullptr;
    std::size_t size_ = 0;
    bool is_open_ = false;

#ifdef _WIN32
    void* file_handle_ = nullptr;     // HANDLE
    void* mapping_handle_ = nullptr;  // HANDLE
#else
    int fd_ = -1;
#endif
};

}  // namespace log_engine
