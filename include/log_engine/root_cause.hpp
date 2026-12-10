#pragma once

#include "log_engine/anomaly_detector.hpp"
#include "log_engine/log_record.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace log_engine {

struct DeployMarker {
    std::int64_t timestamp_sec = 0;
    std::string service;
    std::string marker;
};

struct DimensionContributor {
    std::string dimension;   // host | version | region | endpoint | user_agent | service
    std::string value;
    std::uint64_t error_count = 0;
    double error_share = 0.0;        // Fraction of anomalous errors with this attribute [0..1]
    double lift = 0.0;               // P(attr | anomalous_err) / P(attr | baseline)
    double mutual_information = 0.0; // Bits of mutual information I(Attr=v; ErrorInWindow)
    double composite_score = 0.0;
};

struct RootCauseReport {
    std::int64_t window_start_ts = 0;
    std::int64_t window_end_ts = 0;
    std::string service;
    std::string route;
    std::uint64_t total_anomalous_errors = 0;
    std::string correlated_deploy;
    std::int64_t deploy_lead_seconds = -1;
    std::vector<DimensionContributor> top_contributors;
    std::string human_summary;
};

/**
 * @brief Automated Root-Cause Attribution Engine (Change-Point & Deployment Correlation).
 *
 * Tracks deployment/feature-flag markers and attribute distributions across
 * (host, version, region, endpoint, user_agent, service) per time window.
 * When an anomaly fires, computes Mutual Information & Lift against baseline windows
 * and correlates the nearest preceding deployment/config change.
 */
class RootCauseAnalyzer {
public:
    explicit RootCauseAnalyzer(std::int64_t window_seconds = 60);

    void observe(const LogRecord& rec);

    [[nodiscard]] RootCauseReport attribute_anomaly(const AnomalyAlert& alert) const;

    [[nodiscard]] const std::vector<DeployMarker>& deploy_markers() const noexcept {
        return deploys_;
    }

    void merge_from(const RootCauseAnalyzer& other);

private:
    struct WindowAttrStats {
        std::uint64_t total_events = 0;
        std::uint64_t error_events = 0;
        // "dim=val" -> (total_count, error_count)
        std::unordered_map<std::string, std::pair<std::uint64_t, std::uint64_t>> attr_counts;
    };

    void record_attr(WindowAttrStats& ws, std::string_view dim, std::string_view val, bool is_err);

    std::int64_t window_seconds_ = 60;
    std::vector<DeployMarker> deploys_;
    std::map<std::int64_t, WindowAttrStats> windows_;
};

}  // namespace log_engine
