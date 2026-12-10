#include "log_engine/sigma_ids.hpp"

#include <algorithm>
#include <cstdio>

namespace log_engine {

namespace {

[[nodiscard]] bool contains_ci(std::string_view hay, std::string_view needle) noexcept {
    if (needle.size() > hay.size()) return false;
    auto to_low = [](char c) noexcept -> char {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    };
    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool ok = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (to_low(hay[i + j]) != to_low(needle[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

[[nodiscard]] bool is_auth_failure(const LogRecord& rec, std::string_view line) noexcept {
    if (rec.http_status == 401 || rec.http_status == 403) {
        if (contains_ci(rec.route, "login") || contains_ci(rec.route, "auth") ||
            contains_ci(rec.route, "signin") || contains_ci(rec.service, "auth")) {
            return true;
        }
    }
    return contains_ci(line, "failed login") || contains_ci(line, "invalid password") ||
           contains_ci(line, "auth failed") || contains_ci(line, "authentication failed");
}

}  // namespace

bool SigmaLiteEngine::is_sensitive_recon_path(std::string_view route) noexcept {
    return contains_ci(route, "/.env") || contains_ci(route, "/admin") ||
           contains_ci(route, "/wp-login") || contains_ci(route, "/wp-admin") ||
           contains_ci(route, "/.git") || contains_ci(route, "/etc/passwd") ||
           contains_ci(route, "../") || contains_ci(route, "/phpmyadmin") ||
           contains_ci(route, "/actuator");
}

SigmaLiteEngine::SigmaLiteEngine(SigmaLiteConfig config) : config_(config) {
    if (config_.sliding_window_sec <= 0) config_.sliding_window_sec = 60;
}

void SigmaLiteEngine::observe(const LogRecord& rec, std::string_view raw_or_redacted_line) {
    const std::int64_t ts = rec.timestamp_sec;
    const std::int64_t cutoff = ts - config_.sliding_window_sec;

    if (!rec.source_ip.empty()) {
        IpState& st = ip_states_[std::string(rec.source_ip)];

        // Rule 1: Credential Stuffing (> 20 failed logins across > 5 distinct users in 60s)
        if (is_auth_failure(rec, raw_or_redacted_line)) {
            st.auth_failures.push_back(AuthFailureSample{ts, std::string(rec.user_id)});
            while (!st.auth_failures.empty() && st.auth_failures.front().ts < cutoff) {
                st.auth_failures.pop_front();
            }
            if (st.auth_failures.size() > config_.cred_stuffing_min_failures) {
                std::unordered_set<std::string_view> distinct_users;
                for (const auto& s : st.auth_failures) {
                    if (!s.user_id.empty()) distinct_users.insert(s.user_id);
                }
                if (distinct_users.size() > config_.cred_stuffing_min_distinct_users &&
                    (ts - st.last_cred_alert_ts >= config_.sliding_window_sec)) {
                    st.last_cred_alert_ts = ts;
                    char buf[256];
                    std::snprintf(
                        buf, sizeof(buf),
                        "%zu failed logins across %zu distinct usernames from %.*s in %llds",
                        st.auth_failures.size(), distinct_users.size(),
                        static_cast<int>(rec.source_ip.size()), rec.source_ip.data(),
                        static_cast<long long>(config_.sliding_window_sec));
                    alerts_.push_back(SecurityAlert{
                        SecurityRuleKind::CredentialStuffing,
                        ts,
                        std::string(rec.source_ip),
                        buf,
                        st.auth_failures.size(),
                        distinct_users.size()});
                }
            }
        }

        // Rule 2: Scanner / Recon (high count & ratio of 404/403 on sensitive paths)
        const bool is_403_404 = (rec.http_status == 404 || rec.http_status == 403);
        const bool sens_hit = is_403_404 && is_sensitive_recon_path(rec.route);
        st.recon_events.push_back(ReconSample{ts, sens_hit});
        while (!st.recon_events.empty() && st.recon_events.front().ts < cutoff) {
            st.recon_events.pop_front();
        }

        if (sens_hit && st.recon_events.size() >= config_.recon_min_hits) {
            std::size_t sens_cnt = 0;
            for (const auto& r : st.recon_events) {
                if (r.is_sensitive_403_404) ++sens_cnt;
            }
            const double ratio = static_cast<double>(sens_cnt) / static_cast<double>(st.recon_events.size());
            if (sens_cnt >= config_.recon_min_hits && ratio >= config_.recon_min_ratio &&
                (ts - st.last_recon_alert_ts >= config_.sliding_window_sec)) {
                st.last_recon_alert_ts = ts;
                char buf[256];
                std::snprintf(
                    buf, sizeof(buf),
                    "Scanner/Recon: %zu/%zu (%.0f%%) 403/404 hits on sensitive paths from %.*s",
                    sens_cnt, st.recon_events.size(), ratio * 100.0,
                    static_cast<int>(rec.source_ip.size()), rec.source_ip.data());
                alerts_.push_back(SecurityAlert{
                    SecurityRuleKind::ScannerRecon,
                    ts,
                    std::string(rec.source_ip),
                    buf,
                    sens_cnt,
                    st.recon_events.size()});
            }
        }
    }

    // Rule 3: Data Exfiltration Spike (outbound bytes_out for a single session_token)
    if (rec.bytes_out > 0 && !rec.session_token.empty()) {
        SessionState& ss = session_states_[std::string(rec.session_token)];
        ss.transfers.push_back(ExfilSample{ts, rec.bytes_out});
        ss.window_bytes += rec.bytes_out;
        while (!ss.transfers.empty() && ss.transfers.front().ts < cutoff) {
            ss.window_bytes -= ss.transfers.front().bytes;
            ss.transfers.pop_front();
        }

        const double avg = session_samples_ > 0 ? ewma_session_bytes_ : static_cast<double>(rec.bytes_out);
        const bool is_spike =
            (ss.window_bytes >= config_.exfil_min_bytes) &&
            (static_cast<double>(ss.window_bytes) >= avg * config_.exfil_spike_multiplier);

        if (is_spike && (ts - ss.last_exfil_alert_ts >= config_.sliding_window_sec)) {
            ss.last_exfil_alert_ts = ts;
            char buf[256];
            std::snprintf(
                buf, sizeof(buf),
                "Data exfiltration spike: %llu bytes_out in %llds on session %.*s (baseline %.0f B)",
                static_cast<unsigned long long>(ss.window_bytes),
                static_cast<long long>(config_.sliding_window_sec),
                static_cast<int>(rec.session_token.size()), rec.session_token.data(),
                avg);
            alerts_.push_back(SecurityAlert{
                SecurityRuleKind::DataExfiltrationSpike,
                ts,
                std::string(rec.session_token),
                buf,
                ss.window_bytes,
                ss.transfers.size()});
        }

        // Update baseline slowly with non-anomalous transfers
        if (!is_spike) {
            if (session_samples_ == 0) {
                ewma_session_bytes_ = static_cast<double>(rec.bytes_out);
            } else {
                ewma_session_bytes_ = 0.9 * ewma_session_bytes_ + 0.1 * static_cast<double>(rec.bytes_out);
            }
            ++session_samples_;
        }
    }
}

}  // namespace log_engine
