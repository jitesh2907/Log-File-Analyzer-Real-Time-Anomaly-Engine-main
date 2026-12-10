#include "log_engine/chaos_replay.hpp"

#include "log_engine/anomaly_detector.hpp"
#include "log_engine/drain.hpp"
#include "log_engine/hdr_histogram.hpp"
#include "log_engine/log_record.hpp"
#include "log_engine/pii_redactor.hpp"
#include "log_engine/root_cause.hpp"
#include "log_engine/sigma_ids.hpp"

#include <chrono>
#include <cstdio>
#include <random>
#include <thread>

namespace log_engine {

namespace {

using Clock = std::chrono::steady_clock;

}  // namespace

ChaosSuiteReport ChaosReplayEngine::run(const ChaosReplayConfig& config) {
    ChaosSuiteReport report;
    const auto t_suite_start = Clock::now();

    DrainParser drain;
    AnomalyConfig acfg;
    acfg.window_seconds = config.window_seconds;
    acfg.min_warmup_windows = config.warmup_windows > 2 ? config.warmup_windows - 2 : 4;
    acfg.ewma_alpha = 0.25;
    acfg.z_threshold = 3.0;
    acfg.dead_man_windows = 1;
    AnomalyDetector anomaly(acfg);

    EndpointLatencyTracker latency_tracker(config.window_seconds);
    RootCauseAnalyzer rca(config.window_seconds);
    SigmaLiteEngine sigma;
    PiiRedactor redactor;
    std::string scratch_red;

    std::mt19937_64 rng(config.seed);
    const std::int64_t base_ts = 1796688000;
    std::int64_t cur_window = 0;

    char buf[512];
    const char* regions[] = {"ap-south", "us-east-1", "eu-west-1"};

    auto emit_line = [&](std::string_view raw) {
        ++report.total_lines_replayed;
        std::string_view safe = raw;
        if (redactor.redact(raw, scratch_red)) safe = scratch_red;
        const LogRecord rec = parse_log_record(safe);
        (void)drain.parse(rec, safe);
        anomaly.observe(rec);
        if (rec.latency_ms >= 0.0) {
            latency_tracker.observe(rec.timestamp_sec, rec.service, rec.route, rec.latency_ms);
        }
        rca.observe(rec);
        sigma.observe(rec, safe);
    };

    auto maybe_pace = [&](std::uint64_t lines_sent) {
        if (!config.pace_real_time || config.target_rate_lines_per_sec == 0) return;
        if ((lines_sent & 1023ULL) != 0) return;
        const double target_sec =
            static_cast<double>(lines_sent) / static_cast<double>(config.target_rate_lines_per_sec);
        const auto target_tp =
            t_suite_start + std::chrono::duration_cast<Clock::duration>(std::chrono::duration<double>(target_sec));
        const auto now = Clock::now();
        if (target_tp > now) {
            std::this_thread::sleep_until(target_tp);
        }
    };

    // 1. Clean Warmup Phase (multi-service baseline: checkout, auth, search)
    for (std::size_t w = 0; w < config.warmup_windows; ++w, ++cur_window) {
        const std::int64_t win_ts = base_ts + cur_window * config.window_seconds;
        for (std::size_t i = 0; i < config.lines_per_window; ++i) {
            const std::int64_t ts = win_ts + static_cast<std::int64_t>(i % config.window_seconds);
            const char* reg = regions[i % 3];
            const int pick = static_cast<int>(i % 3);
            int n = 0;
            if (pick == 0) {
                n = std::snprintf(
                    buf, sizeof(buf),
                    "%lld INFO service=checkout route=/checkout status=200 region=%s "
                    "version=v2.4.0 host=node-01 latency_ms=%u User %u ok\n",
                    static_cast<long long>(ts), reg, static_cast<unsigned>(18 + (rng() % 12)),
                    static_cast<unsigned>(1000 + (rng() % 5000)));
            } else if (pick == 1) {
                n = std::snprintf(
                    buf, sizeof(buf),
                    "%lld INFO service=auth route=/api/v1/login status=200 region=%s "
                    "version=v1.9.0 host=node-02 latency_ms=%u Auth ok\n",
                    static_cast<long long>(ts), reg, static_cast<unsigned>(12 + (rng() % 8)));
            } else {
                n = std::snprintf(
                    buf, sizeof(buf),
                    "%lld INFO service=search route=/api/v1/search status=200 region=%s "
                    "version=v3.1.0 host=node-03 latency_ms=%u Search ok\n",
                    static_cast<long long>(ts), reg, static_cast<unsigned>(22 + (rng() % 15)));
            }
            if (n > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(n) - 1));
            maybe_pace(report.total_lines_replayed);
        }
    }

    report.warmup_false_positives = anomaly.alerts().size() + sigma.alerts().size();

    const bool run_all = (config.scenario == ChaosScenario::All);

    // 2. Scenario A: Gradual Memory-Leak Slowdown (latency creeps 20ms -> 900ms on /checkout)
    if (run_all || config.scenario == ChaosScenario::MemoryLeakSlowdown) {
        const double baseline_p99 =
            latency_tracker.query_slice("checkout", "/checkout", base_ts,
                                        base_ts + cur_window * config.window_seconds)
                .p99_ms;
        const auto t_inj = Clock::now();
        bool detected = false;
        double det_ms = 0.0;
        double peak_p99 = baseline_p99;

        for (int step = 0; step < 3; ++step, ++cur_window) {
            const std::int64_t win_ts = base_ts + cur_window * config.window_seconds;
            const double leak_lat = 120.0 + step * 350.0;
            for (std::size_t i = 0; i < config.lines_per_window; ++i) {
                const std::int64_t ts = win_ts + static_cast<std::int64_t>(i % config.window_seconds);
                const int pick = static_cast<int>(i % 3);
                int n = 0;
                if (pick == 0) {
                    n = std::snprintf(
                        buf, sizeof(buf),
                        "%lld WARN service=checkout route=/checkout status=200 region=ap-south "
                        "version=v2.4.0 host=node-01 latency_ms=%.1f GC pause pressure\n",
                        static_cast<long long>(ts), leak_lat + static_cast<double>(rng() % 50));
                } else {
                    n = std::snprintf(
                        buf, sizeof(buf),
                        "%lld INFO service=%s route=%s status=200 region=us-east-1 latency_ms=15 ok\n",
                        static_cast<long long>(ts),
                        (pick == 1 ? "auth" : "search"),
                        (pick == 1 ? "/api/v1/login" : "/api/v1/search"));
                }
                if (n > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(n) - 1));
                maybe_pace(report.total_lines_replayed);
            }
            const auto slice = latency_tracker.query_slice("checkout", "/checkout", win_ts, win_ts + config.window_seconds);
            peak_p99 = std::max(peak_p99, slice.p99_ms);
            if (!detected && slice.p99_ms > std::max(100.0, baseline_p99 * 3.0)) {
                detected = true;
                det_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_inj).count();
            }
        }
        char det_buf[192];
        std::snprintf(det_buf, sizeof(det_buf),
                      "checkout p99 drifted from %.1fms -> %.1fms", baseline_p99, peak_p99);
        report.detections.push_back(ChaosDetectionResult{"memory_leak_slowdown", detected, det_ms, det_buf});
    }

    // 3. Scenario B: Sudden Cascading DB Timeout (deploy marker + 5xx burst on node-04)
    if (run_all || config.scenario == ChaosScenario::CascadingDbTimeout) {
        const std::size_t prev_alerts = anomaly.alerts().size();
        const std::size_t prev_sigs = drain.new_error_signatures().size();
        const auto t_inj = Clock::now();
        bool detected = false;
        double det_ms = 0.0;

        const std::int64_t win_ts = base_ts + cur_window * config.window_seconds;
        {
            const int dn = std::snprintf(
                buf, sizeof(buf),
                "%lld INFO service=checkout route=/deploy DEPLOY version=v2.5.0 node=node-04\n",
                static_cast<long long>(win_ts));
            if (dn > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(dn) - 1));
        }

        for (std::size_t i = 0; i < config.lines_per_window; ++i) {
            const std::int64_t ts = win_ts + static_cast<std::int64_t>(i % config.window_seconds);
            const int pick = static_cast<int>(i % 3);
            int n = 0;
            if (pick == 0) {
                n = std::snprintf(
                    buf, sizeof(buf),
                    "%lld ERROR service=checkout route=/checkout status=503 region=ap-south "
                    "version=v2.5.0 host=node-04 trace_id=tr-chaos-%zu latency_ms=920 "
                    "err_code=DB_LOCK_TIMEOUT Cascading DB timeout on pool\n",
                    static_cast<long long>(ts), i);
            } else {
                n = std::snprintf(
                    buf, sizeof(buf),
                    "%lld INFO service=%s route=%s status=200 region=us-east-1 latency_ms=16 ok\n",
                    static_cast<long long>(ts),
                    (pick == 1 ? "auth" : "search"),
                    (pick == 1 ? "/api/v1/login" : "/api/v1/search"));
            }
            if (n > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(n) - 1));
            maybe_pace(report.total_lines_replayed);

            if (!detected && (drain.new_error_signatures().size() > prev_sigs ||
                              anomaly.alerts().size() > prev_alerts)) {
                detected = true;
                det_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_inj).count();
            }
        }
        ++cur_window;
        // Advance window so EWMA/Z-Score flushes if not already flushed
        {
            const std::int64_t next_ts = base_ts + cur_window * config.window_seconds;
            const int fn = std::snprintf(
                buf, sizeof(buf),
                "%lld INFO service=auth route=/api/v1/login status=200 region=us-east-1 latency_ms=14 ok\n",
                static_cast<long long>(next_ts));
            if (fn > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(fn) - 1));
            if (!detected && anomaly.alerts().size() > prev_alerts) {
                detected = true;
                det_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_inj).count();
            }
        }

        report.detections.push_back(ChaosDetectionResult{
            "cascading_db_timeout", detected, det_ms,
            "Triggered Brand-New Error Signature + EWMA Z-Score spike"});
    }

    // 4. Scenario C: Brute-Force / Credential Stuffing IP Burst
    if (run_all || config.scenario == ChaosScenario::BruteForceIpBurst) {
        const std::size_t prev_sec = sigma.alerts().size();
        const auto t_inj = Clock::now();
        bool detected = false;
        double det_ms = 0.0;
        const std::int64_t win_ts = base_ts + cur_window * config.window_seconds;

        for (int a = 0; a < 30; ++a) {
            const int n = std::snprintf(
                buf, sizeof(buf),
                "%lld WARN service=auth route=/api/v1/login status=401 source_ip=198.51.100.88 "
                "user_id=victim_%02d latency_ms=9 Authentication failed\n",
                static_cast<long long>(win_ts + (a % 5)), a % 10);
            if (n > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(n) - 1));
            if (!detected && sigma.alerts().size() > prev_sec) {
                detected = true;
                det_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_inj).count();
            }
        }
        report.detections.push_back(ChaosDetectionResult{
            "brute_force_ip_burst", detected, det_ms,
            "Sigma-Lite Credential Stuffing rule fired"});
    }

    // 5. Scenario D: Silent Traffic Drop (search service goes completely silent)
    if (run_all || config.scenario == ChaosScenario::SilentTrafficDrop) {
        const std::size_t prev_alerts = anomaly.alerts().size();
        const auto t_inj = Clock::now();
        bool detected = false;
        double det_ms = 0.0;
        ++cur_window;
        const std::int64_t win_ts = base_ts + cur_window * config.window_seconds;

        // Emit traffic only for auth/checkout, 0 lines for search!
        for (std::size_t i = 0; i < 100; ++i) {
            const int n = std::snprintf(
                buf, sizeof(buf),
                "%lld INFO service=auth route=/api/v1/login status=200 region=us-east-1 latency_ms=12 ok\n",
                static_cast<long long>(win_ts + static_cast<std::int64_t>(i % config.window_seconds)));
            if (n > 0) emit_line(std::string_view(buf, static_cast<std::size_t>(n) - 1));
        }
        anomaly.flush();
        for (std::size_t i = prev_alerts; i < anomaly.alerts().size(); ++i) {
            if (anomaly.alerts()[i].type == AnomalyType::DeadManSilentDrop &&
                anomaly.alerts()[i].service == "search") {
                detected = true;
                det_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_inj).count();
                break;
            }
        }
        report.detections.push_back(ChaosDetectionResult{
            "silent_traffic_drop", detected, det_ms,
            "Dead-Man Silent Drop detected on service=search"});
    }

    report.elapsed_seconds = std::chrono::duration<double>(Clock::now() - t_suite_start).count();
    report.achieved_lines_per_sec =
        report.elapsed_seconds > 0.0
            ? static_cast<double>(report.total_lines_replayed) / report.elapsed_seconds
            : 0.0;
    return report;
}

}  // namespace log_engine
