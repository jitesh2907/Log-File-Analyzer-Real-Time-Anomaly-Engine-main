#pragma once

#include "log_engine/log_record.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace log_engine {

struct TraceIndexConfig {
    std::size_t max_traces = 100000;  // Bounded RAM guard for trace correlation map
    std::size_t max_events_per_trace = 128;
};

struct TraceEvent {
    std::uint32_t doc_id = 0;
    std::int64_t timestamp_ms = 0;
    double latency_ms = -1.0;
    Severity severity = Severity::Unknown;
    std::uint16_t http_status = 0;
    std::string service;
    std::string route;
    std::string span_id;
    std::string redacted_line;
};

struct TraceTimeline {
    std::string trace_id;
    std::vector<TraceEvent> steps;
    double total_span_ms = 0.0;
    bool has_error = false;
    std::size_t bottleneck_step_index = 0;
    std::string bottleneck_service;
    std::string bottleneck_reason;
};

/**
 * @brief Secondary Hash Index for Distributed Trace & Session Reconstruction.
 *
 * Indexes redacted log lines by `trace_id` / `request_id` / `correlation_id`
 * and reconstructs cross-service chronological execution timelines highlighting
 * the exact step where latency spiked or an error occurred.
 */
class TraceIndex {
public:
    explicit TraceIndex(TraceIndexConfig config = {});

    void observe(std::uint32_t doc_id, const LogRecord& rec, std::string_view redacted_line);

    [[nodiscard]] std::optional<TraceTimeline> reconstruct(std::string_view trace_id) const;

    /**
     * @brief Returns trace_ids that contain at least one error/5xx event.
     */
    [[nodiscard]] std::vector<std::string> error_trace_ids(std::size_t limit = 50) const;

    [[nodiscard]] std::size_t trace_count() const noexcept { return traces_.size(); }

    void merge_from(const TraceIndex& other);

private:
    struct TraceBucket {
        bool has_error = false;
        std::vector<TraceEvent> events;
    };

    TraceIndexConfig config_;
    std::unordered_map<std::string, TraceBucket> traces_;
};

}  // namespace log_engine
