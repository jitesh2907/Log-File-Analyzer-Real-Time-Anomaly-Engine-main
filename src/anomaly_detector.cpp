#include "log_engine/anomaly_detector.hpp"

#include <algorithm>
#include <cmath>

namespace log_engine {

namespace {

[[nodiscard]] inline std::string make_route_key(std::string_view service, std::string_view route) {
    std::string key;
    key.reserve(service.size() + 1 + route.size());
    key.append(service);
    key.push_back('|');
    key.append(route);
    return key;
}

inline void update_ewma(double x, double alpha, std::size_t count, double& mean, double& var) noexcept {
    if (count == 0) {
        mean = x;
        var = 0.0;
    } else {
        const double diff = x - mean;
        mean += alpha * diff;
        var = (1.0 - alpha) * (var + alpha * diff * diff);
    }
}

}  // namespace

AnomalyDetector::AnomalyDetector(AnomalyConfig config) : config_(config) {
    if (config_.window_seconds <= 0) {
        config_.window_seconds = 60;
    }
    if (config_.ewma_alpha <= 0.0 || config_.ewma_alpha > 1.0) {
        config_.ewma_alpha = 0.25;
    }
}

void AnomalyDetector::observe(const LogRecord& rec) {
    observe_batch(rec.timestamp_sec, rec.service, rec.route, 1, rec.is_error() ? 1 : 0);
}

void AnomalyDetector::observe_batch(std::int64_t timestamp_sec,
                                      std::string_view service,
                                      std::string_view route,
                                      std::uint64_t total_count,
                                      std::uint64_t error_count) {
    if (total_count == 0) return;

    const std::int64_t win_start =
        (timestamp_sec >= 0) ? (timestamp_sec - (timestamp_sec % config_.window_seconds)) : 0;

    if (current_window_start_ < 0) {
        current_window_start_ = win_start;
    } else if (win_start > current_window_start_) {
        advance_to_window(win_start);
    }

    const std::string key = make_route_key(service, route);
    auto [it, inserted] = routes_.try_emplace(key);
    if (inserted) {
        it->second.service = std::string(service);
        it->second.route = std::string(route);
    }
    it->second.cur_total += total_count;
    it->second.cur_errors += error_count;
}

void AnomalyDetector::flush() {
    if (current_window_start_ >= 0) {
        evaluate_and_update_window(current_window_start_,
                                   current_window_start_ + config_.window_seconds);
        current_window_start_ += config_.window_seconds;
    }
}

void AnomalyDetector::advance_to_window(std::int64_t target_window_start) {
    // Cap synthetic empty-window catchup to prevent runaway loops on corrupted timestamps
    constexpr std::int64_t kMaxGapWindows = 10000;
    std::int64_t gap_windows = (target_window_start - current_window_start_) / config_.window_seconds;
    if (gap_windows > kMaxGapWindows) {
        evaluate_and_update_window(current_window_start_,
                                   current_window_start_ + config_.window_seconds);
        current_window_start_ = target_window_start;
        return;
    }

    while (current_window_start_ < target_window_start) {
        evaluate_and_update_window(current_window_start_,
                                   current_window_start_ + config_.window_seconds);
        current_window_start_ += config_.window_seconds;
    }
}

void AnomalyDetector::evaluate_and_update_window(std::int64_t win_start, std::int64_t win_end) {
    for (auto& [key, st] : routes_) {
        const double obs_total = static_cast<double>(st.cur_total);
        const double obs_err = static_cast<double>(st.cur_errors);

        bool err_anomaly_fired = false;
        bool dead_man_fired = false;

        if (st.windows_seen >= config_.min_warmup_windows) {
            // 1. Adaptive EWMA Z-Score check for Error Spikes
            const double err_stddev = std::max(std::sqrt(st.ewma_error_var), config_.min_error_stddev);
            const double z_err = (obs_err - st.ewma_errors) / err_stddev;
            if (z_err > config_.z_threshold && st.cur_errors >= config_.min_error_count_to_alert) {
                err_anomaly_fired = true;
                AnomalyAlert alert;
                alert.type = AnomalyType::ErrorSpikeZScore;
                alert.window_start_ts = win_start;
                alert.window_end_ts = win_end;
                alert.service = st.service;
                alert.route = st.route;
                alert.observed_total = st.cur_total;
                alert.observed_errors = st.cur_errors;
                alert.baseline_mean = st.ewma_errors;
                alert.baseline_stddev = err_stddev;
                alert.z_score = z_err;
                alerts_.push_back(std::move(alert));
            }

            // 2. Dead-Man / Silent Drop check for previously active routes
            if (st.ewma_total >= config_.min_active_traffic) {
                const double tot_stddev = std::max(std::sqrt(st.ewma_total_var), config_.min_traffic_stddev);
                const double z_tot = (obs_total - st.ewma_total) / tot_stddev;
                const bool is_silent = (st.cur_total == 0) ||
                                       (obs_total <= st.ewma_total * config_.silent_drop_ratio &&
                                        z_tot < -config_.z_threshold);
                if (is_silent) {
                    ++st.consecutive_silent_windows;
                    if (st.consecutive_silent_windows >= config_.dead_man_windows) {
                        dead_man_fired = true;
                        AnomalyAlert alert;
                        alert.type = AnomalyType::DeadManSilentDrop;
                        alert.window_start_ts = win_start;
                        alert.window_end_ts = win_end;
                        alert.service = st.service;
                        alert.route = st.route;
                        alert.observed_total = st.cur_total;
                        alert.observed_errors = st.cur_errors;
                        alert.baseline_mean = st.ewma_total;
                        alert.baseline_stddev = tot_stddev;
                        alert.z_score = z_tot;
                        alerts_.push_back(std::move(alert));
                    }
                } else {
                    st.consecutive_silent_windows = 0;
                }
            }
        }

        // Update EWMA baselines (with outlier protection when anomalies fire)
        double err_for_update = obs_err;
        if (err_anomaly_fired && config_.clamp_anomalies_in_baseline) {
            const double err_stddev = std::max(std::sqrt(st.ewma_error_var), config_.min_error_stddev);
            err_for_update = st.ewma_errors + config_.z_threshold * err_stddev;
        }
        update_ewma(err_for_update, config_.ewma_alpha, st.windows_seen, st.ewma_errors, st.ewma_error_var);

        if (!(dead_man_fired && config_.clamp_anomalies_in_baseline)) {
            update_ewma(obs_total, config_.ewma_alpha, st.windows_seen, st.ewma_total, st.ewma_total_var);
        }

        ++st.windows_seen;
        st.cur_total = 0;
        st.cur_errors = 0;
    }
}

std::vector<RouteBaselineSnapshot> AnomalyDetector::baselines() const {
    std::vector<RouteBaselineSnapshot> out;
    out.reserve(routes_.size());
    for (const auto& [key, st] : routes_) {
        RouteBaselineSnapshot snap;
        snap.service = st.service;
        snap.route = st.route;
        snap.windows_seen = st.windows_seen;
        snap.ewma_total = st.ewma_total;
        snap.ewma_total_stddev = std::sqrt(st.ewma_total_var);
        snap.ewma_errors = st.ewma_errors;
        snap.ewma_error_stddev = std::sqrt(st.ewma_error_var);
        out.push_back(std::move(snap));
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        if (a.service != b.service) return a.service < b.service;
        return a.route < b.route;
    });
    return out;
}

}  // namespace log_engine
