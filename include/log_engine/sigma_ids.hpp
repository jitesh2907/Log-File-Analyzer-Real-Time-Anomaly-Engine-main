#pragma once

#include "log_engine/log_record.hpp"

#include <cstdint>
#include <deque>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace log_engine {

enum class SecurityRuleKind : std::uint8_t {
    CredentialStuffing = 0,
    ScannerRecon = 1,
    DataExfiltrationSpike = 2
};

[[nodiscard]] constexpr const char* security_rule_to_string(SecurityRuleKind r) noexcept {
    switch (r) {
        case SecurityRuleKind::CredentialStuffing: return "CREDENTIAL_STUFFING";
        case SecurityRuleKind::ScannerRecon: return "SCANNER_RECON";
        case SecurityRuleKind::DataExfiltrationSpike: return "DATA_EXFILTRATION_SPIKE";
        default: return "UNKNOWN";
    }
}

struct SigmaLiteConfig {
    std::int64_t sliding_window_sec = 60;

    // Rule 1: Credential Stuffing (> 20 failed logins across > 5 distinct users from 1 IP in 60s)
    std::size_t cred_stuffing_min_failures = 20;
    std::size_t cred_stuffing_min_distinct_users = 5;

    // Rule 2: Scanner / Recon (404/403 ratio & count on sensitive paths from 1 IP)
    std::size_t recon_min_hits = 10;
    double recon_min_ratio = 0.70;

    // Rule 3: Data Exfiltration Spike (bytes_out for single session_token or IP)
    std::uint64_t exfil_min_bytes = 10ULL * 1024ULL * 1024ULL;  // 10 MB in window
    double exfil_spike_multiplier = 5.0;  // >= 5x baseline session bytes
};

struct SecurityAlert {
    SecurityRuleKind rule = SecurityRuleKind::CredentialStuffing;
    std::int64_t timestamp_sec = 0;
    std::string entity;  // source_ip or session_token
    std::string summary;
    std::uint64_t metric_value = 0;
    std::size_t distinct_targets = 0;
};

/**
 * @brief Behavioral Security & Intrusion Detection Engine (Sigma-Lite).
 *
 * Maintains stateful sliding-window entity tracking per source_ip / session_token
 * to detect Credential Stuffing, Sensitive-Path Scanner/Recon, and Data Exfiltration spikes.
 */
class SigmaLiteEngine {
public:
    explicit SigmaLiteEngine(SigmaLiteConfig config = {});

    void observe(const LogRecord& rec, std::string_view raw_or_redacted_line);

    [[nodiscard]] const std::vector<SecurityAlert>& alerts() const noexcept { return alerts_; }

    [[nodiscard]] static bool is_sensitive_recon_path(std::string_view route) noexcept;

private:
    struct AuthFailureSample {
        std::int64_t ts = 0;
        std::string user_id;
    };

    struct ReconSample {
        std::int64_t ts = 0;
        bool is_sensitive_403_404 = false;
    };

    struct ExfilSample {
        std::int64_t ts = 0;
        std::uint64_t bytes = 0;
    };

    struct IpState {
        std::deque<AuthFailureSample> auth_failures;
        std::deque<ReconSample> recon_events;
        std::int64_t last_cred_alert_ts = -1000000;
        std::int64_t last_recon_alert_ts = -1000000;
    };

    struct SessionState {
        std::deque<ExfilSample> transfers;
        std::uint64_t window_bytes = 0;
        std::int64_t last_exfil_alert_ts = -1000000;
    };

    SigmaLiteConfig config_;
    std::unordered_map<std::string, IpState> ip_states_;
    std::unordered_map<std::string, SessionState> session_states_;
    double ewma_session_bytes_ = 0.0;
    std::uint64_t session_samples_ = 0;
    std::vector<SecurityAlert> alerts_;
};

}  // namespace log_engine
