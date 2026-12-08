#include "log_engine/trace_index.hpp"

#include <algorithm>

namespace log_engine {

TraceIndex::TraceIndex(TraceIndexConfig config) : config_(config) {}

void TraceIndex::observe(std::uint32_t doc_id, const LogRecord& rec, std::string_view redacted_line) {
    if (rec.trace_id.empty()) return;

    auto it = traces_.find(std::string(rec.trace_id));
    if (it == traces_.end()) {
        if (config_.max_traces > 0 && traces_.size() >= config_.max_traces) {
            // Evict a non-error trace if budget reached so anomalous traces are retained
            for (auto ev = traces_.begin(); ev != traces_.end(); ++ev) {
                if (!ev->second.has_error) {
                    traces_.erase(ev);
                    break;
                }
            }
            if (traces_.size() >= config_.max_traces) {
                return;
            }
        }
        it = traces_.emplace(std::string(rec.trace_id), TraceBucket{}).first;
    }

    TraceBucket& bucket = it->second;
    if (rec.is_error()) {
        bucket.has_error = true;
    }
    if (bucket.events.size() >= config_.max_events_per_trace) {
        return;
    }

    TraceEvent evt;
    evt.doc_id = doc_id;
    evt.timestamp_ms = rec.timestamp_ms > 0 ? rec.timestamp_ms : (rec.timestamp_sec * 1000LL);
    evt.latency_ms = rec.latency_ms;
    evt.severity = rec.severity;
    evt.http_status = rec.http_status;
    evt.service = std::string(rec.service);
    evt.route = std::string(rec.route);
    evt.span_id = std::string(rec.span_id);
    evt.redacted_line = std::string(redacted_line);
    bucket.events.push_back(std::move(evt));
}

std::optional<TraceTimeline> TraceIndex::reconstruct(std::string_view trace_id) const {
    auto it = traces_.find(std::string(trace_id));
    if (it == traces_.end() || it->second.events.empty()) {
        return std::nullopt;
    }

    TraceTimeline tl;
    tl.trace_id = it->first;
    tl.steps = it->second.events;
    tl.has_error = it->second.has_error;

    std::sort(tl.steps.begin(), tl.steps.end(), [](const TraceEvent& a, const TraceEvent& b) {
        if (a.timestamp_ms != b.timestamp_ms) return a.timestamp_ms < b.timestamp_ms;
        return a.doc_id < b.doc_id;
    });

    if (tl.steps.size() >= 2) {
        tl.total_span_ms = static_cast<double>(tl.steps.back().timestamp_ms - tl.steps.front().timestamp_ms);
    }

    // Highlight exact service step where failure occurred or latency spiked highest
    double max_lat = -1.0;
    std::size_t max_lat_idx = 0;
    bool found_err = false;
    std::size_t first_err_idx = 0;

    for (std::size_t i = 0; i < tl.steps.size(); ++i) {
        const auto& s = tl.steps[i];
        double step_lat = s.latency_ms;
        if (step_lat < 0.0 && i > 0) {
            step_lat = static_cast<double>(s.timestamp_ms - tl.steps[i - 1].timestamp_ms);
        }
        if (step_lat > max_lat) {
            max_lat = step_lat;
            max_lat_idx = i;
        }
        if (!found_err && (s.severity >= Severity::Error || s.http_status >= 500)) {
            found_err = true;
            first_err_idx = i;
        }
    }

    if (found_err) {
        // If error step also has elevated latency or is the root failing hop, highlight it
        tl.bottleneck_step_index = first_err_idx;
        tl.bottleneck_service = tl.steps[first_err_idx].service;
        tl.bottleneck_reason = "Error/5xx failure at service step";
        if (max_lat > 0.0 && max_lat_idx == first_err_idx) {
            tl.bottleneck_reason = "Latency spike + Error/5xx failure at service step";
        }
    } else {
        tl.bottleneck_step_index = max_lat_idx;
        tl.bottleneck_service = tl.steps[max_lat_idx].service;
        tl.bottleneck_reason = "Highest step latency";
    }

    return tl;
}

std::vector<std::string> TraceIndex::error_trace_ids(std::size_t limit) const {
    std::vector<std::string> out;
    for (const auto& [tid, bucket] : traces_) {
        if (bucket.has_error) {
            out.push_back(tid);
            if (limit > 0 && out.size() >= limit) break;
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

void TraceIndex::merge_from(const TraceIndex& other) {
    for (const auto& [tid, obucket] : other.traces_) {
        auto& dst = traces_[tid];
        if (obucket.has_error) dst.has_error = true;
        for (const auto& evt : obucket.events) {
            if (dst.events.size() >= config_.max_events_per_trace) break;
            dst.events.push_back(evt);
        }
    }
}

}  // namespace log_engine
