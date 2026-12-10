#pragma once

#include <cstdint>
#include <string_view>

namespace log_engine {

enum class Severity : std::uint8_t {
    Unknown = 0,
    Trace = 1,
    Debug = 2,
    Info = 3,
    Warn = 4,
    Error = 5,
    Fatal = 6
};

[[nodiscard]] constexpr const char* severity_to_string(Severity s) noexcept {
    switch (s) {
        case Severity::Trace: return "TRACE";
        case Severity::Debug: return "DEBUG";
        case Severity::Info: return "INFO";
        case Severity::Warn: return "WARN";
        case Severity::Error: return "ERROR";
        case Severity::Fatal: return "FATAL";
        default: return "UNKNOWN";
    }
}

/**
 * @brief Zero-copy parsed representation of a single log line.
 *
 * All string_view fields point directly into the memory-mapped file buffer
 * without heap allocations.
 */
struct LogRecord {
    std::int64_t timestamp_sec = 0;
    std::int64_t timestamp_ms = 0;
    Severity severity = Severity::Unknown;
    std::uint16_t http_status = 0;
    double latency_ms = -1.0;
    std::uint64_t bytes_out = 0;
    std::string_view service = "default";
    std::string_view route = "/";
    std::string_view region;
    std::string_view host;
    std::string_view version;
    std::string_view user_agent;
    std::string_view source_ip;
    std::string_view user_id;
    std::string_view session_token;
    std::string_view trace_id;
    std::string_view span_id;
    std::string_view deploy_marker;
    std::string_view message;

    [[nodiscard]] bool is_error() const noexcept {
        return severity >= Severity::Error || http_status >= 500;
    }
};

/**
 * @brief Parse a raw or redacted log line into a zero-copy LogRecord.
 */
[[nodiscard]] LogRecord parse_log_record(std::string_view line) noexcept;

/**
 * @brief Fast zero-allocation ISO-8601 / epoch timestamp parser returning Unix seconds (and optional ms).
 */
[[nodiscard]] bool parse_timestamp_fast(std::string_view tok, std::int64_t& out_epoch_sec,
                                        std::int64_t* out_epoch_ms = nullptr) noexcept;

}  // namespace log_engine
