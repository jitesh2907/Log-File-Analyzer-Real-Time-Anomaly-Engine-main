#include "log_engine/mapped_file.hpp"

#include <stdexcept>
#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace log_engine {

MappedFile::~MappedFile() {
    close();
}

MappedFile::MappedFile(MappedFile&& other) noexcept
    : data_(std::exchange(other.data_, nullptr)),
      size_(std::exchange(other.size_, 0)),
      is_open_(std::exchange(other.is_open_, false))
#ifdef _WIN32
      ,
      file_handle_(std::exchange(other.file_handle_, nullptr)),
      mapping_handle_(std::exchange(other.mapping_handle_, nullptr))
#else
      ,
      fd_(std::exchange(other.fd_, -1))
#endif
{
}

MappedFile& MappedFile::operator=(MappedFile&& other) noexcept {
    if (this != &other) {
        close();
        data_ = std::exchange(other.data_, nullptr);
        size_ = std::exchange(other.size_, 0);
        is_open_ = std::exchange(other.is_open_, false);
#ifdef _WIN32
        file_handle_ = std::exchange(other.file_handle_, nullptr);
        mapping_handle_ = std::exchange(other.mapping_handle_, nullptr);
#else
        fd_ = std::exchange(other.fd_, -1);
#endif
    }
    return *this;
}

void MappedFile::open(const std::string& path) {
    close();

#ifdef _WIN32
    HANDLE hFile = ::CreateFileA(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);

    if (hFile == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("MappedFile: failed to open file: " + path);
    }

    LARGE_INTEGER fileSize{};
    if (!::GetFileSizeEx(hFile, &fileSize)) {
        ::CloseHandle(hFile);
        throw std::runtime_error("MappedFile: failed to stat file size: " + path);
    }

    size_ = static_cast<std::size_t>(fileSize.QuadPart);
    if (size_ == 0) {
        file_handle_ = hFile;
        is_open_ = true;
        return;
    }

    HANDLE hMap = ::CreateFileMappingA(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (hMap == nullptr) {
        ::CloseHandle(hFile);
        size_ = 0;
        throw std::runtime_error("MappedFile: CreateFileMappingA failed for: " + path);
    }

    void* viewPtr = ::MapViewOfFile(hMap, FILE_MAP_READ, 0, 0, 0);
    if (viewPtr == nullptr) {
        ::CloseHandle(hMap);
        ::CloseHandle(hFile);
        size_ = 0;
        throw std::runtime_error("MappedFile: MapViewOfFile failed for: " + path);
    }

    file_handle_ = hFile;
    mapping_handle_ = hMap;
    data_ = static_cast<const char*>(viewPtr);
    is_open_ = true;
#else
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) {
        throw std::runtime_error("MappedFile: failed to open file: " + path);
    }

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        throw std::runtime_error("MappedFile: fstat failed for: " + path);
    }

    size_ = static_cast<std::size_t>(st.st_size);
    if (size_ == 0) {
        fd_ = fd;
        is_open_ = true;
        return;
    }

    void* ptr = ::mmap(nullptr, size_, PROT_READ, MAP_PRIVATE, fd, 0);
    if (ptr == MAP_FAILED) {
        ::close(fd);
        size_ = 0;
        throw std::runtime_error("MappedFile: mmap failed for: " + path);
    }

#ifdef MADV_SEQUENTIAL
    ::madvise(ptr, size_, MADV_SEQUENTIAL);
#endif

    fd_ = fd;
    data_ = static_cast<const char*>(ptr);
    is_open_ = true;
#endif
}

void MappedFile::close() noexcept {
#ifdef _WIN32
    if (data_ != nullptr) {
        ::UnmapViewOfFile(data_);
        data_ = nullptr;
    }
    if (mapping_handle_ != nullptr) {
        ::CloseHandle(static_cast<HANDLE>(mapping_handle_));
        mapping_handle_ = nullptr;
    }
    if (file_handle_ != nullptr) {
        ::CloseHandle(static_cast<HANDLE>(file_handle_));
        file_handle_ = nullptr;
    }
#else
    if (data_ != nullptr && size_ > 0) {
        ::munmap(const_cast<char*>(data_), size_);
        data_ = nullptr;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
#endif
    size_ = 0;
    is_open_ = false;
}

}  // namespace log_engine
