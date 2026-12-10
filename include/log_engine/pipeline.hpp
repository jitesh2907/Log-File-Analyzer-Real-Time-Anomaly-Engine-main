#pragma once

#include "log_engine/anomaly_detector.hpp"
#include "log_engine/blackbox_buffer.hpp"
#include "log_engine/drain.hpp"
#include "log_engine/hdr_histogram.hpp"
#include "log_engine/incident_store.hpp"
#include "log_engine/inverted_index.hpp"
#include "log_engine/live_tailer.hpp"
#include "log_engine/pii_redactor.hpp"
#include "log_engine/root_cause.hpp"
#include "log_engine/sigma_ids.hpp"
#include "log_engine/tiered_storage.hpp"
#include "log_engine/trace_index.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace log_engine {

enum class PipelineMode : std::uint8_t {
    Spsc = 0,       // 1 SIMD mmap producer -> SpscRingBuffer -> 1 consumer
    Mpmc = 1,       // 1 SIMD mmap producer -> MpmcRingBuffer -> N workers + aggregator
    SingleThread = 2
};

struct PipelineConfig {
    PipelineMode mode = PipelineMode::Spsc;
    std::size_t worker_threads = 0;  // 0 = hardware_concurrency (for Mpmc mode)
    DrainConfig drain{};
    AnomalyConfig anomaly{};

    bool enable_redaction = true;
    RedactionConfig redaction{};

    bool enable_inverted_index = true;
    InvertedIndexConfig inverted_index{};

    bool enable_trace_index = true;
    TraceIndexConfig trace_index{};

    bool enable_blackbox_snapshots = true;
    BlackboxConfig blackbox{};

    bool enable_hdr_histograms = true;
    bool enable_root_cause = true;
    bool enable_sigma_ids = true;
    SigmaLiteConfig sigma{};

    std::string tiered_storage_dir;
    TieredStorageConfig tiered_storage{};

    std::string sqlite_db_path;
    std::string webhook_url;
    bool webhook_live_post = false;
};

struct PipelineResult {
    std::size_t file_size_bytes = 0;
    std::uint64_t total_lines = 0;
    std::uint64_t error_lines = 0;
    double elapsed_seconds = 0.0;
    double throughput_gb_per_sec = 0.0;
    std::size_t peak_rss_bytes = 0;

    std::size_t cluster_count = 0;
    std::vector<LogCluster> top_clusters;
    std::vector<NewSignatureEvent> new_error_signatures;
    std::vector<AnomalyAlert> anomaly_alerts;
    std::vector<RouteBaselineSnapshot> route_baselines;

    RedactionStats redaction_stats;
    std::shared_ptr<InvertedIndex> inverted_index;
    std::shared_ptr<TraceIndex> trace_index;
    std::vector<IncidentSnapshot> incident_snapshots;
    std::vector<WebhookRecord> webhook_history;

    std::shared_ptr<EndpointLatencyTracker> latency_tracker;
    std::vector<EndpointLatencySummary> latency_summaries;
    std::vector<RootCauseReport> root_cause_reports;
    std::vector<SecurityAlert> security_alerts;
    std::shared_ptr<TieredColumnarStore> tiered_store;
    TailerStats tailer_stats;
};

struct BenchmarkComparison {
    std::size_t file_size_bytes = 0;
    std::uint64_t total_lines = 0;

    double mmap_simd_scan_sec = 0.0;
    double mmap_simd_scan_gb_s = 0.0;

    double spsc_pipeline_sec = 0.0;
    double spsc_pipeline_gb_s = 0.0;
    std::size_t spsc_peak_rss_bytes = 0;

    double mpmc_pipeline_sec = 0.0;
    double mpmc_pipeline_gb_s = 0.0;
    std::size_t mpmc_peak_rss_bytes = 0;

    double ifstream_getline_sec = 0.0;
    double ifstream_getline_gb_s = 0.0;
    std::size_t ifstream_peak_rss_bytes = 0;
};

/**
 * @brief Run full zero-copy mmap + SIMD + RingBuffer + Drain + Anomaly pipeline on `file_path`.
 */
[[nodiscard]] PipelineResult run_pipeline(const std::string& file_path,
                                          const PipelineConfig& config = {});

/**
 * @brief Run live rotation-aware `tail -f` ingestion with backpressure on `file_path`.
 */
[[nodiscard]] PipelineResult run_live_tail(const std::string& file_path,
                                           const PipelineConfig& config,
                                           const BackpressureConfig& bp_config,
                                           const std::atomic<bool>& stop_flag,
                                           std::size_t max_idle_polls = 0);

/**
 * @brief Benchmark zero-copy mmap+SIMD+RingBuffer vs standard std::ifstream getline.
 */
[[nodiscard]] BenchmarkComparison run_benchmark_comparison(const std::string& file_path,
                                                           const PipelineConfig& config = {});

/**
 * @brief Generate a realistic synthetic microservice outage log file for testing/benchmarking.
 */
void generate_synthetic_log_file(const std::string& output_path,
                                 std::size_t target_size_mb,
                                 std::uint64_t seed = 42);

}  // namespace log_engine
