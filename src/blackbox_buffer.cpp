#include "log_engine/blackbox_buffer.hpp"

#include <algorithm>
#include <sstream>

namespace log_engine {

namespace {

void append_json_escaped(std::ostringstream& os, std::string_view s) {
    os << '"';
    for (char c : s) {
        switch (c) {
            case '"': os << "\\\""; break;
            case '\\': os << "\\\\"; break;
            case '\n': os << "\\n"; break;
            case '\r': os << "\\r"; break;
            case '\t': os << "\\t"; break;
            default: os << c; break;
        }
    }
    os << '"';
}

}  // namespace

std::string IncidentSnapshot::to_webhook_json() const {
    std::ostringstream os;
    // Compatible with both Slack Incoming Webhooks (`text` + `blocks`/`attachments`)
    // and Discord Webhooks (`content` + `embeds`).
    std::string headline = "[" + trigger_type + "] " + service + " " + route + " — " + summary;

    os << "{";
    os << "\"text\":";
    append_json_escaped(os, headline);
    os << ",\"content\":";
    append_json_escaped(os, headline);
    os << ",\"snapshot_id\":" << snapshot_id;
    os << ",\"triggered_ts\":" << triggered_ts;
    os << ",\"trigger_type\":";
    append_json_escaped(os, trigger_type);
    os << ",\"service\":";
    append_json_escaped(os, service);
    os << ",\"route\":";
    append_json_escaped(os, route);
    os << ",\"trace_id\":";
    append_json_escaped(os, trace_id);
    os << ",\"z_score\":" << z_score;
    os << ",\"baseline_mean\":" << baseline_mean;
    os << ",\"observed_count\":" << observed_count;
    os << ",\"context_line_count\":" << context_lines.size();
    os << ",\"context_tail\":[";
    const std::size_t preview_start = context_lines.size() > 10 ? context_lines.size() - 10 : 0;
    for (std::size_t i = preview_start; i < context_lines.size(); ++i) {
        if (i > preview_start) os << ',';
        append_json_escaped(os, context_lines[i].redacted_line);
    }
    os << "]}";
    return os.str();
}

BlackboxBuffer::BlackboxBuffer(BlackboxConfig config) : config_(config) {
    if (config_.retention_seconds <= 0) config_.retention_seconds = 60;
    if (config_.max_entries == 0) config_.max_entries = 5000;
}

void BlackboxBuffer::push(std::uint32_t doc_id, const LogRecord& rec, std::string_view redacted_line) {
    const std::int64_t ts = rec.timestamp_sec;
    if (ts > 0) {
        const std::int64_t cutoff = ts - config_.retention_seconds;
        while (!ring_.empty() && ring_.front().timestamp_sec > 0 && ring_.front().timestamp_sec < cutoff) {
            ring_.pop_front();
        }
    }
    while (ring_.size() >= config_.max_entries) {
        ring_.pop_front();
    }

    BlackboxEntry entry;
    entry.doc_id = doc_id;
    entry.timestamp_sec = ts;
    entry.severity = rec.severity;
    entry.service = std::string(rec.service);
    entry.route = std::string(rec.route);
    entry.trace_id = std::string(rec.trace_id);
    entry.redacted_line = std::string(redacted_line);
    ring_.push_back(std::move(entry));
}

IncidentSnapshot BlackboxBuffer::freeze_snapshot(std::string_view trigger_type,
                                                 std::int64_t triggered_ts,
                                                 std::string_view service,
                                                 std::string_view route,
                                                 std::string_view summary,
                                                 double z_score,
                                                 double baseline_mean,
                                                 std::uint64_t observed_count,
                                                 std::size_t max_context_lines) {
    IncidentSnapshot snap;
    snap.snapshot_id = next_snapshot_id_++;
    snap.triggered_ts = triggered_ts;
    snap.trigger_type = std::string(trigger_type);
    snap.service = std::string(service);
    snap.route = std::string(route);
    snap.summary = std::string(summary);
    snap.z_score = z_score;
    snap.baseline_mean = baseline_mean;
    snap.observed_count = observed_count;

    const std::int64_t min_ts =
        (triggered_ts > 0) ? (triggered_ts - config_.retention_seconds) : 0;

    std::vector<BlackboxEntry> filtered;
    for (const auto& e : ring_) {
        if (triggered_ts > 0 && e.timestamp_sec > 0 && e.timestamp_sec < min_ts) {
            continue;
        }
        filtered.push_back(e);
    }

    if (max_context_lines > 0 && filtered.size() > max_context_lines) {
        filtered.erase(filtered.begin(),
                       filtered.begin() + static_cast<std::ptrdiff_t>(filtered.size() - max_context_lines));
    }

    // Attach most recent matching error/service trace_id for instant 1-click drilldown
    for (auto it = filtered.rbegin(); it != filtered.rend(); ++it) {
        if (!it->trace_id.empty() &&
            (service.empty() || it->service == service)) {
            snap.trace_id = it->trace_id;
            break;
        }
    }
    if (snap.trace_id.empty()) {
        for (auto it = filtered.rbegin(); it != filtered.rend(); ++it) {
            if (!it->trace_id.empty()) {
                snap.trace_id = it->trace_id;
                break;
            }
        }
    }

    snap.context_lines = std::move(filtered);
    return snap;
}

}  // namespace log_engine
