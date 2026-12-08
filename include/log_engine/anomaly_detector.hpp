#pragma once

#include "log_engine/log_record.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace log_engine {

enum class AnomalyType : std::uint8_t {
    ErrorSpikeZScore = 0,
    DeadManSilentDrop = 1
};

[[nodiscard]] constexpr const char* anomaly_type_to_string(AnomalyType t) noexcept {
    switch (t) {
        case AnomalyType::ErrorSpikeZScore: return "ERROR_SPIKE_ZSCORE";
        case AnomalyType::DeadManSilentDrop: return "DEAD_MAN_SILENT_DROP";
        default: return "UNKNOWN";
    }
}

struct AnomalyConfig {
    std::int64_t window_seconds = 60;      // Tumbling/sliding evaluation interval
    double ewma_alpha = 0.25;              // EWMA smoothing factor (0 < alpha <= 1)
    double z_threshold = 3.0;              // Trigger anomaly when deviation > 3.0 sigma
    std::size_t min_warmup_windows = 6;    // Windows needed before firing statistical alerts
    double min_error_stddev = 0.5;         // Floor on error-count stddev to prevent 0-division
    double min_traffic_stddev = 1.0;       // Floor on traffic stddev
    std::uint64_t min_error_count_to_alert = 2;  // Avoid single-blip noise
    double min_active_traffic = 5.0;       // Minimum EWMA req/window to monitor for dead-man drop
    double silent_drop_ratio = 0.05;       // <= 5% of baseline (or 0) counts as silent drop
    std::size_t dead_man_windows = 1;      // Consecutive silent windows before Dead-Man alert
    bool clamp_anomalies_in_baseline = true;  // Winsorize spikes so outages don't poison baseline
};

struct AnomalyAlert {
    AnomalyType type = AnomalyType::ErrorSpikeZScore;
    std::int64_t window_start_ts = 0;
    std::int64_t window_end_ts = 0;
    std::string service;
    std::string route;
    std::uint64_t observed_total = 0;
    std::uint64_t observed_errors = 0;
    double baseline_mean = 0.0;
    double baseline_stddev = 0.0;
    double z_score = 0.0;
};

struct RouteBaselineSnapshot {
    std::string service;
    std::string route;
    std::size_t windows_seen = 0;
    double ewma_total = 0.0;
    double ewma_total_stddev = 0.0;
    double ewma_errors = 0.0;
    double ewma_error_stddev = 0.0;
};

/**
 * @brief Adaptive EWMA + Z-Score & Dead-Man Silent Drop Anomaly Detector.
 *
 * Tracks per-(service, route) Exponentially Weighted Moving Average (EWMA) and
 * EWMA variance/stddev across configurable time windows. Fires alerts only when
 * observed error counts exceed baseline by > z_threshold * sigma, or when an
 * active route suffers a Dead-Man / Silent Drop (traffic drops to 0 or near-0).
 */
class AnomalyDetector {
public:
    explicit AnomalyDetector(AnomalyConfig config = {});

    /**
     * @brief Record a single LogRecord into the adaptive time-window detector.
     */
    void observe(const LogRecord& rec);

    /**
     * @brief Record an aggregated batch of events in O(1) for a single window/service/route.
     */
    void observe_batch(std::int64_t timestamp_sec,
                       std::string_view service,
                       std::string_view route,
                       std::uint64_t total_count,
                       std::uint64_t error_count);

    /**
     * @brief Flush the current in-progress window (call at EOF or end of stream).
     */
    void flush();

    [[nodiscard]] const std::vector<AnomalyAlert>& alerts() const noexcept { return alerts_; }
    [[nodiscard]] std::vector<RouteBaselineSnapshot> baselines() const;
    [[nodiscard]] std::size_t tracked_routes_count() const noexcept { return routes_.size(); }

private:
    struct RouteState {
        std::string service;
        std::string route;

        // Current window accumulators
        std::uint64_t cur_total = 0;
        std::uint64_t cur_errors = 0;

        // EWMA statistics
        std::size_t windows_seen = 0;
        double ewma_total = 0.0;
        double ewma_total_var = 0.0;
        double ewma_errors = 0.0;
        double ewma_error_var = 0.0;
        std::size_t consecutive_silent_windows = 0;
    };

    void advance_to_window(std::int64_t target_window_start);
    void evaluate_and_update_window(std::int64_t win_start, std::int64_t win_end);

    AnomalyConfig config_;
    std::int64_t current_window_start_ = -1;
    std::unordered_map<std::string, RouteState> routes_;
    std::vector<AnomalyAlert> alerts_;
};

}  // namespace log_engine
