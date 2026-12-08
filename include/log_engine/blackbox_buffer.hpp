#pragma once

#include "log_engine/log_record.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <vector>

namespace log_engine {

struct BlackboxConfig {
    std::int64_t retention_seconds = 60;  // Keep last N seconds of DEBUG/INFO/WARN/ERROR in RAM
    std::size_t max_entries = 5000;       // Hard circular-buffer cap to bound RAM
};

struct BlackboxEntry {
    std::uint32_t doc_id = 0;
    std::int64_t timestamp_sec = 0;
    Severity severity = Severity::Unknown;
    std::string service;
    std::string route;
    std::string trace_id;
    std::string redacted_line;
};

struct IncidentSnapshot {
    std::uint64_t snapshot_id = 0;
    std::int64_t triggered_ts = 0;
    std::string trigger_type;   // ERROR_SPIKE_ZSCORE | DEAD_MAN_SILENT_DROP | NEW_ERROR_SIGNATURE
    std::string service;
    std::string route;
    std::string trace_id;       // Most recent trace_id in window if available
    std::string summary;
    double z_score = 0.0;
    double baseline_mean = 0.0;
    std::uint64_t observed_count = 0;
    std::vector<BlackboxEntry> context_lines;

    /**
     * @brief Render Slack/Discord-compatible structured JSON webhook payload.
     */
    [[nodiscard]] std::string to_webhook_json() const;
};

/**
 * @brief Continuous Tail-Based Circular Buffer for Incident Blackbox Snapshots.
 *
 * Retains the trailing N seconds of all redacted logs (DEBUG/INFO/WARN/ERROR) in RAM.
 * When an anomaly fires, freezes a point-in-time IncidentSnapshot with full pre-crash
 * INFO/DEBUG context instead of persisting 100% of routine logs to disk.
 */
class BlackboxBuffer {
public:
    explicit BlackboxBuffer(BlackboxConfig config = {});

    void push(std::uint32_t doc_id, const LogRecord& rec, std::string_view redacted_line);

    [[nodiscard]] IncidentSnapshot freeze_snapshot(std::string_view trigger_type,
                                                   std::int64_t triggered_ts,
                                                   std::string_view service,
                                                   std::string_view route,
                                                   std::string_view summary,
                                                   double z_score = 0.0,
                                                   double baseline_mean = 0.0,
                                                   std::uint64_t observed_count = 0,
                                                   std::size_t max_context_lines = 200);

    [[nodiscard]] std::size_t size() const noexcept { return ring_.size(); }
    [[nodiscard]] const std::deque<BlackboxEntry>& entries() const noexcept { return ring_; }

private:
    BlackboxConfig config_;
    std::deque<BlackboxEntry> ring_;
    std::uint64_t next_snapshot_id_ = 1;
};

}  // namespace log_engine
