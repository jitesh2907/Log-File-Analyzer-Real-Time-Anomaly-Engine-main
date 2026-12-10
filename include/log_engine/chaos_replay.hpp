#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace log_engine {

enum class ChaosScenario : std::uint8_t {
    All = 0,
    MemoryLeakSlowdown = 1,
    CascadingDbTimeout = 2,
    BruteForceIpBurst = 3,
    SilentTrafficDrop = 4
};

struct ChaosReplayConfig {
    ChaosScenario scenario = ChaosScenario::All;
    std::uint64_t target_rate_lines_per_sec = 200000;  // 10k..500k+ lines/sec
    std::size_t warmup_windows = 8;
    std::size_t lines_per_window = 2000;
    std::int64_t window_seconds = 10;
    std::uint64_t seed = 2026;
    bool pace_real_time = false;  // true = sleep-pace to exact target_rate_lines_per_sec
};

struct ChaosDetectionResult {
    std::string scenario_name;
    bool detected = false;
    double detection_latency_ms = 0.0;
    std::string details;
};

struct ChaosSuiteReport {
    std::uint64_t total_lines_replayed = 0;
    double elapsed_seconds = 0.0;
    double achieved_lines_per_sec = 0.0;
    std::size_t warmup_false_positives = 0;
    std::vector<ChaosDetectionResult> detections;
};

/**
 * @brief Deterministic Chaos & Log-Replay Benchmark Suite.
 *
 * Streams deterministic multi-service traffic into the live Drain + AnomalyDetector +
 * HDR Histogram + Root-Cause Attribution + Sigma-Lite IDS pipeline, injects controlled
 * chaos scenarios (Memory-Leak Slowdown, Cascading DB Timeout, Brute-Force IP Burst,
 * Silent Traffic Drop), verifies 0 false positives during clean warmup, and measures
 * exact detection latency in milliseconds.
 */
class ChaosReplayEngine {
public:
    [[nodiscard]] static ChaosSuiteReport run(const ChaosReplayConfig& config = {});
};

}  // namespace log_engine
