#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

#if defined(__AVX2__) || defined(__SSE2__)
#include <immintrin.h>
#endif

namespace log_engine {

/**
 * @brief Reports which SIMD backend is compiled in for newline/delimiter scanning.
 */
[[nodiscard]] inline const char* simd_backend_name() noexcept {
#if defined(__AVX2__)
    return "AVX2";
#elif defined(__SSE2__)
    return "SSE2";
#else
    return "Scalar/memchr";
#endif
}

/**
 * @brief SIMD-accelerated search for the first occurrence of `needle` in `[ptr, ptr + len)`.
 * @return Offset of the first match, or `len` if not found.
 */
[[nodiscard]] inline std::size_t find_char_simd(const char* ptr, std::size_t len, char needle) noexcept {
    std::size_t i = 0;

#if defined(__AVX2__)
    if (len >= 32) {
        const __m256i v_needle = _mm256_set1_epi8(needle);
        for (; i + 32 <= len; i += 32) {
            const __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + i));
            const __m256i eq = _mm256_cmpeq_epi8(chunk, v_needle);
            const uint32_t mask = static_cast<uint32_t>(_mm256_movemask_epi8(eq));
            if (mask != 0) {
                return i + static_cast<std::size_t>(std::countr_zero(mask));
            }
        }
    }
#endif

#if defined(__SSE2__)
    if (i + 16 <= len) {
        const __m128i v_needle = _mm_set1_epi8(needle);
        for (; i + 16 <= len; i += 16) {
            const __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr + i));
            const __m128i eq = _mm_cmpeq_epi8(chunk, v_needle);
            const uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(eq));
            if (mask != 0) {
                return i + static_cast<std::size_t>(std::countr_zero(mask));
            }
        }
    }
#endif

    if (i < len) {
        const void* found = std::memchr(ptr + i, static_cast<unsigned char>(needle), len - i);
        if (found != nullptr) {
            return static_cast<std::size_t>(static_cast<const char*>(found) - ptr);
        }
    }
    return len;
}

/**
 * @brief SIMD-accelerated newline counter for throughput benchmarking.
 */
[[nodiscard]] inline std::size_t count_newlines_simd(const char* ptr, std::size_t len) noexcept {
    std::size_t count = 0;
    std::size_t i = 0;

#if defined(__AVX2__)
    if (len >= 32) {
        const __m256i v_nl = _mm256_set1_epi8('\n');
        for (; i + 32 <= len; i += 32) {
            const __m256i chunk = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(ptr + i));
            const __m256i eq = _mm256_cmpeq_epi8(chunk, v_nl);
            const uint32_t mask = static_cast<uint32_t>(_mm256_movemask_epi8(eq));
            if (mask != 0) {
                count += static_cast<std::size_t>(std::popcount(mask));
            }
        }
    }
#elif defined(__SSE2__)
    if (len >= 16) {
        const __m128i v_nl = _mm_set1_epi8('\n');
        for (; i + 16 <= len; i += 16) {
            const __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(ptr + i));
            const __m128i eq = _mm_cmpeq_epi8(chunk, v_nl);
            const uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(eq));
            if (mask != 0) {
                count += static_cast<std::size_t>(std::popcount(mask));
            }
        }
    }
#endif

    for (; i < len; ++i) {
        if (ptr[i] == '\n') {
            ++count;
        }
    }
    return count;
}

/**
 * @brief Zero-copy line iterator backed by SIMD newline scanning.
 */
class SimdLineCursor {
public:
    explicit SimdLineCursor(std::string_view buffer) noexcept
        : ptr_(buffer.data()), len_(buffer.size()), pos_(0) {}

    SimdLineCursor(const char* ptr, std::size_t len) noexcept
        : ptr_(ptr), len_(len), pos_(0) {}

    [[nodiscard]] bool has_next() const noexcept { return pos_ < len_; }

    /**
     * @brief Returns the next line as a zero-copy std::string_view (strips trailing '\r').
     */
    [[nodiscard]] bool next(std::string_view& out_line) noexcept {
        if (pos_ >= len_) {
            return false;
        }
        const std::size_t rel = find_char_simd(ptr_ + pos_, len_ - pos_, '\n');
        std::size_t line_len = rel;
        if (line_len > 0 && ptr_[pos_ + line_len - 1] == '\r') {
            --line_len;
        }
        out_line = std::string_view(ptr_ + pos_, line_len);
        pos_ += rel;
        if (pos_ < len_ && ptr_[pos_] == '\n') {
            ++pos_;
        }
        return true;
    }

    /**
     * @brief Returns offset and length of next line relative to base pointer (zero-copy).
     */
    [[nodiscard]] bool next_span(std::size_t& out_offset, std::uint32_t& out_len) noexcept {
        if (pos_ >= len_) {
            return false;
        }
        const std::size_t rel = find_char_simd(ptr_ + pos_, len_ - pos_, '\n');
        std::size_t line_len = rel;
        if (line_len > 0 && ptr_[pos_ + line_len - 1] == '\r') {
            --line_len;
        }
        out_offset = pos_;
        out_len = static_cast<std::uint32_t>(line_len);
        pos_ += rel;
        if (pos_ < len_ && ptr_[pos_] == '\n') {
            ++pos_;
        }
        return true;
    }

    [[nodiscard]] std::size_t bytes_consumed() const noexcept { return pos_; }

private:
    const char* ptr_;
    std::size_t len_;
    std::size_t pos_;
};

}  // namespace log_engine
