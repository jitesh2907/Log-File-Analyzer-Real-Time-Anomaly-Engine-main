#include "log_engine/root_cause.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>

namespace log_engine {

namespace {

inline double safe_log2(double x) noexcept {
    return x > 0.0 ? std::log2(x) : 0.0;
}

// Compute 2x2 binary Mutual Information I(X; Y) where:
// X in {attr present, attr absent}, Y in {anomalous error, normal/baseline}
double binary_mutual_info(double n11, double n10, double n01, double n00) noexcept {
    const double N = n11 + n10 + n01 + n00;
    if (N <= 0.0) return 0.0;
    auto term = [&](double nij, double ni, double nj) -> double {
        if (nij <= 0.0 || ni <= 0.0 || nj <= 0.0) return 0.0;
        return (nij / N) * safe_log2((nij * N) / (ni * nj));
    };
    const double n1_ = n11 + n10;
    const double n0_ = n01 + n00;
    const double n_1 = n11 + n01;
    const double n_0 = n10 + n00;
    return std::max(0.0, term(n11, n1_, n_1) + term(n10, n1_, n_0) +
                             term(n01, n0_, n_1) + term(n00, n0_, n_0));
}

}  // namespace

RootCauseAnalyzer::RootCauseAnalyzer(std::int64_t window_seconds)
    : window_seconds_(window_seconds > 0 ? window_seconds : 60) {}

void RootCauseAnalyzer::record_attr(WindowAttrStats& ws,
                                    std::string_view dim,
                                    std::string_view val,
                                    bool is_err) {
    if (val.empty()) return;
    std::string key;
    key.reserve(dim.size() + 1 + val.size());
    key.append(dim);
    key.push_back('=');
    key.append(val);
    auto& p = ws.attr_counts[key];
    ++p.first;
    if (is_err) ++p.second;
}

void RootCauseAnalyzer::observe(const LogRecord& rec) {
    if (!rec.deploy_marker.empty()) {
        DeployMarker dm;
        dm.timestamp_sec = rec.timestamp_sec;
        dm.service = std::string(rec.service);
        dm.marker = std::string(rec.deploy_marker);
        deploys_.push_back(std::move(dm));
    }

    const std::int64_t win_start =
        (rec.timestamp_sec >= 0) ? (rec.timestamp_sec - (rec.timestamp_sec % window_seconds_)) : 0;
    auto& ws = windows_[win_start];
    const bool is_err = rec.is_error();
    ++ws.total_events;
    if (is_err) ++ws.error_events;

    record_attr(ws, "version", rec.version, is_err);
    record_attr(ws, "host", rec.host, is_err);
    record_attr(ws, "region", rec.region, is_err);
    record_attr(ws, "endpoint", rec.route, is_err);
    record_attr(ws, "user_agent", rec.user_agent, is_err);
    record_attr(ws, "service", rec.service, is_err);
}

RootCauseReport RootCauseAnalyzer::attribute_anomaly(const AnomalyAlert& alert) const {
    RootCauseReport rep;
    rep.window_start_ts = alert.window_start_ts;
    rep.window_end_ts = alert.window_end_ts;
    rep.service = alert.service;
    rep.route = alert.route;

    // 1. Find nearest preceding deployment/config change before window_end_ts
    std::int64_t best_ts = -1;
    for (const auto& dm : deploys_) {
        if (dm.timestamp_sec <= alert.window_end_ts && dm.timestamp_sec >= best_ts) {
            if (dm.service == alert.service || dm.service == "default" || best_ts < 0) {
                best_ts = dm.timestamp_sec;
                rep.correlated_deploy = dm.marker;
                rep.deploy_lead_seconds = alert.window_start_ts - dm.timestamp_sec;
            }
        }
    }

    auto wit = windows_.find(alert.window_start_ts);
    if (wit == windows_.end() || wit->second.error_events == 0) {
        rep.human_summary = rep.correlated_deploy.empty()
                                ? "No attribute metadata in anomalous window"
                                : "Nearest change: " + rep.correlated_deploy;
        return rep;
    }

    const WindowAttrStats& anom_win = wit->second;
    rep.total_anomalous_errors = anom_win.error_events;

    // Aggregate baseline distribution from all prior non-anomalous windows
    std::uint64_t base_total = 0;
    std::unordered_map<std::string, std::uint64_t> base_attr_totals;
    for (const auto& [ts, ws] : windows_) {
        if (ts >= alert.window_start_ts) break;
        base_total += ws.total_events;
        for (const auto& [k, cnts] : ws.attr_counts) {
            base_attr_totals[k] += cnts.first;
        }
    }
    if (base_total == 0) {
        base_total = anom_win.total_events;
        for (const auto& [k, cnts] : anom_win.attr_counts) {
            base_attr_totals[k] = cnts.first;
        }
    }

    const double anom_errs = static_cast<double>(anom_win.error_events);
    const double base_n = static_cast<double>(std::max<std::uint64_t>(1, base_total));

    for (const auto& [key, cnts] : anom_win.attr_counts) {
        if (cnts.second == 0) continue;
        const std::size_t eq = key.find('=');
        const double err_share = static_cast<double>(cnts.second) / anom_errs;
        const double base_cnt = static_cast<double>(
            base_attr_totals.count(key) ? base_attr_totals.at(key) : 0ULL);
        // Laplace-smoothed baseline probability
        const double p_base = (base_cnt + 0.5) / (base_n + 1.0);
        const double lift = err_share / p_base;

        // 2x2 contingency between (attr in anomalous errors) vs (attr in baseline)
        const double n11 = static_cast<double>(cnts.second);
        const double n01 = std::max(0.0, anom_errs - n11);
        const double n10 = base_cnt;
        const double n00 = std::max(0.0, base_n - n10);
        const double mi = binary_mutual_info(n11, n10, n01, n00);

        DimensionContributor dc;
        dc.dimension = key.substr(0, eq);
        dc.value = key.substr(eq + 1);
        dc.error_count = cnts.second;
        dc.error_share = err_share;
        dc.lift = lift;
        dc.mutual_information = mi;
        dc.composite_score = err_share * std::log1p(lift) + mi * 4.0;
        rep.top_contributors.push_back(std::move(dc));
    }

    std::sort(rep.top_contributors.begin(), rep.top_contributors.end(),
              [](const DimensionContributor& a, const DimensionContributor& b) {
                  return a.composite_score > b.composite_score;
              });
    if (rep.top_contributors.size() > 6) {
        rep.top_contributors.resize(6);
    }

    if (!rep.top_contributors.empty()) {
        char buf[384];
        const auto& top = rep.top_contributors[0];
        if (rep.top_contributors.size() >= 2) {
            const auto& second = rep.top_contributors[1];
            std::snprintf(
                buf, sizeof(buf),
                "%.1f%% of anomalous errors share %s=%s (lift=%.1fx) and %.1f%% on %s=%s%s%s",
                top.error_share * 100.0, top.dimension.c_str(), top.value.c_str(), top.lift,
                second.error_share * 100.0, second.dimension.c_str(), second.value.c_str(),
                rep.correlated_deploy.empty() ? "" : "; preceded by ",
                rep.correlated_deploy.c_str());
        } else {
            std::snprintf(
                buf, sizeof(buf),
                "%.1f%% of anomalous errors come from %s=%s (lift=%.1fx)%s%s",
                top.error_share * 100.0, top.dimension.c_str(), top.value.c_str(), top.lift,
                rep.correlated_deploy.empty() ? "" : "; preceded by ",
                rep.correlated_deploy.c_str());
        }
        rep.human_summary = buf;
    }

    return rep;
}

void RootCauseAnalyzer::merge_from(const RootCauseAnalyzer& other) {
    deploys_.insert(deploys_.end(), other.deploys_.begin(), other.deploys_.end());
    std::sort(deploys_.begin(), deploys_.end(), [](const DeployMarker& a, const DeployMarker& b) {
        return a.timestamp_sec < b.timestamp_sec;
    });
    for (const auto& [win_ts, ows] : other.windows_) {
        auto& dst = windows_[win_ts];
        dst.total_events += ows.total_events;
        dst.error_events += ows.error_events;
        for (const auto& [k, cnts] : ows.attr_counts) {
            auto& dp = dst.attr_counts[k];
            dp.first += cnts.first;
            dp.second += cnts.second;
        }
    }
}

}  // namespace log_engine
