#include "log_engine/chaos_replay.hpp"
#include "log_engine/pipe_query.hpp"
#include "log_engine/pipeline.hpp"
#include "log_engine/simd_scanner.hpp"
#include "log_engine/web_ui.hpp"

#include <atomic>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <string>
#include <string_view>

namespace {

void print_usage(const char* prog) {
    std::cout
        << "Log File Analyzer & Real-Time Anomaly Engine (SIMD backend: "
        << log_engine::simd_backend_name() << ")\n\n"
        << "Usage:\n"
        << "  " << prog << " analyze <logfile> [options]\n"
        << "  " << prog << " tail <logfile> [options]\n"
        << "  " << prog << " serve <logfile> [--port <8080>] [options]\n"
        << "  " << prog << " bench <logfile> [options]\n"
        << "  " << prog << " chaos [--scenario <all|memory_leak|db_timeout|brute_force|silent_drop>] [--rate <lps>] [--pace]\n"
        << "  " << prog << " generate <output_logfile> [--size-mb <N>] [--seed <S>]\n\n"
        << "Options:\n"
        << "  --mode <spsc|mpmc|single>   Ingestion ring-buffer mode (default: spsc)\n"
        << "  --workers <N>               Worker count for mpmc mode (default: auto)\n"
        << "  --window <sec>              Anomaly window seconds (default: 60)\n"
        << "  --z-threshold <sigma>       EWMA Z-score threshold (default: 3.0)\n"
        << "  --alpha <val>               EWMA alpha (default: 0.25)\n"
        << "  --sim <val>                 Drain similarity threshold (default: 0.5)\n"
        << "  --sqlite <db_path>          Persist Tail-Based Incident Snapshots to SQLite\n"
        << "  --tiered-dir <dir>          Write Zstd-compressed columnar time segments to <dir>\n"
        << "  --webhook <url>             Slack/Discord webhook URL for incident alerts\n"
        << "  --webhook-live              Actually HTTP POST webhooks via curl\n"
        << "  --query <expr>              Run Roaring Bitmap query (e.g. \"level:ERROR AND service:checkout\")\n"
        << "  --pipe <spl_expr>           Run pipe query (e.g. \"endpoint:/api/v1/checkout | p99(latency_ms) by region\")\n"
        << "  --trace <trace_id>          Reconstruct cross-service timeline for trace_id\n"
        << "  --index-budget-mb <MB>      Memory budget cap for Roaring inverted index (default: 64)\n"
        << "  --no-redact                 Disable in-flight PII & secret redaction\n"
        << "  --no-index                  Disable Roaring inverted index\n"
        << "  --no-trace                  Disable trace_id correlation index\n"
        << "  --port <port>               HTTP port for `serve` Web UI (default: 8080)\n"
        << "  --json                      Output machine-readable JSON summary\n";
}

double bytes_to_mb(std::size_t b) noexcept {
    return static_cast<double>(b) / (1024.0 * 1024.0);
}

void print_json_escaped(std::ostream& os, std::string_view s) {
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

void print_report_text(const log_engine::PipelineResult& res,
                       log_engine::PipelineMode mode,
                       const std::string& log_path,
                       const std::string& query_expr,
                       const std::string& pipe_expr,
                       const std::string& trace_id) {
    const char* mode_str = (mode == log_engine::PipelineMode::Spsc)   ? "SPSC RingBuffer"
                         : (mode == log_engine::PipelineMode::Mpmc)   ? "MPMC RingBuffer"
                                                                      : "Single-Thread";
    std::cout << std::fixed << std::setprecision(3);
    std::cout << "=== Log Analysis Report ===\n";
    std::cout << "SIMD Backend         : " << log_engine::simd_backend_name() << "\n";
    std::cout << "Pipeline Mode        : " << mode_str << "\n";
    std::cout << "File Size            : " << bytes_to_mb(res.file_size_bytes) << " MB\n";
    std::cout << "Total Lines          : " << res.total_lines << "\n";
    std::cout << "Error Lines          : " << res.error_lines << "\n";
    std::cout << "Elapsed Time         : " << res.elapsed_seconds << " s\n";
    std::cout << "Throughput           : " << res.throughput_gb_per_sec << " GB/s\n";
    std::cout << "Peak RSS Memory      : " << bytes_to_mb(res.peak_rss_bytes) << " MB\n";
    std::cout << "Unique Log Clusters  : " << res.cluster_count << "\n";
    std::cout << "PII Redacted Lines   : " << res.redaction_stats.lines_modified
              << " (api_keys=" << res.redaction_stats.api_keys_masked
              << ", jwt/bearer=" << res.redaction_stats.jwt_bearer_masked
              << ", cc=" << res.redaction_stats.credit_cards_masked
              << ", emails=" << res.redaction_stats.emails_hashed
              << ", ips=" << res.redaction_stats.ips_hashed << ")\n";
    if (res.inverted_index) {
        std::cout << "Roaring Index        : " << res.inverted_index->term_count() << " terms, "
                  << (static_cast<double>(res.inverted_index->exact_bitmap_memory_bytes()) / 1024.0)
                  << " KB RAM\n";
    }
    if (res.trace_index) {
        std::cout << "Correlated Traces    : " << res.trace_index->trace_count() << "\n";
    }
    std::cout << "Incident Snapshots   : " << res.incident_snapshots.size()
              << " (webhooks queued/sent=" << res.webhook_history.size() << ")\n\n";

    std::cout << "--- Top Canonical Log Templates (Drain) ---\n";
    for (const auto& c : res.top_clusters) {
        std::cout << "  [#" << c.id << " | count=" << c.count
                  << (c.is_error_signature ? " | ERR" : "") << "] "
                  << c.template_string() << "\n";
    }

    std::cout << "\n--- Brand-New Error Signatures (" << res.new_error_signatures.size() << ") ---\n";
    for (const auto& sig : res.new_error_signatures) {
        std::cout << "  [Cluster #" << sig.cluster_id
                  << " | ts=" << sig.timestamp_sec
                  << " | " << log_engine::severity_to_string(sig.severity)
                  << " | svc=" << sig.service
                  << " | route=" << sig.route << "] "
                  << sig.template_str << "\n";
    }

    std::cout << "\n--- Adaptive EWMA / Z-Score & Dead-Man Alerts (" << res.anomaly_alerts.size() << ") ---\n";
    for (const auto& a : res.anomaly_alerts) {
        std::cout << "  [" << log_engine::anomaly_type_to_string(a.type)
                  << " | win=" << a.window_start_ts << ".." << a.window_end_ts
                  << " | svc=" << a.service << " | route=" << a.route << "] "
                  << "obs_total=" << a.observed_total
                  << " obs_err=" << a.observed_errors
                  << " baseline=" << a.baseline_mean
                  << " stddev=" << a.baseline_stddev
                  << " z=" << a.z_score << "\n";
    }

    if (!res.root_cause_reports.empty()) {
        std::cout << "\n--- Automated Root-Cause Attribution (" << res.root_cause_reports.size() << ") ---\n";
        for (const auto& rc : res.root_cause_reports) {
            std::cout << "  [win=" << rc.window_start_ts << ".." << rc.window_end_ts
                      << " | svc=" << rc.service << "] " << rc.human_summary << "\n";
        }
    }

    if (!res.latency_summaries.empty()) {
        std::cout << "\n--- HDR Latency Histograms (per endpoint) ---\n";
        for (const auto& h : res.latency_summaries) {
            std::cout << "  [" << h.service << " " << h.route << " | n=" << h.count << "] "
                      << "p50=" << h.p50_ms << "ms p95=" << h.p95_ms
                      << "ms p99=" << h.p99_ms << "ms p99.9=" << h.p999_ms
                      << "ms max=" << h.max_ms << "ms\n";
        }
    }

    if (!res.security_alerts.empty()) {
        std::cout << "\n--- Sigma-Lite Behavioral Security Alerts (" << res.security_alerts.size() << ") ---\n";
        for (const auto& sa : res.security_alerts) {
            std::cout << "  [" << log_engine::security_rule_to_string(sa.rule)
                      << " | ts=" << sa.timestamp_sec
                      << " | entity=" << sa.entity << "] " << sa.summary << "\n";
        }
    }

    if (res.tiered_store) {
        std::cout << "\n--- Tiered Zstd Columnar Storage ---\n";
        std::cout << "  Segments=" << res.tiered_store->segments().size()
                  << " | Raw=" << bytes_to_mb(res.tiered_store->total_raw_bytes()) << " MB"
                  << " | Compressed=" << bytes_to_mb(res.tiered_store->total_compressed_bytes()) << " MB"
                  << " | Ratio=" << res.tiered_store->compression_ratio() << "x\n";
    }

    if (!res.incident_snapshots.empty()) {
        std::cout << "\n--- Tail-Based Incident Blackbox Snapshots (sample) ---\n";
        const std::size_t lim = std::min<std::size_t>(3, res.incident_snapshots.size());
        for (std::size_t i = 0; i < lim; ++i) {
            const auto& s = res.incident_snapshots[i];
            std::cout << "  [Snapshot #" << s.snapshot_id << " | " << s.trigger_type
                      << " | svc=" << s.service << " | trace=" << s.trace_id
                      << " | context_lines=" << s.context_lines.size() << "] "
                      << s.summary << "\n";
        }
    }

    if (!query_expr.empty() && res.inverted_index) {
        const auto qr = res.inverted_index->query(query_expr, 10);
        std::cout << "\n--- Roaring Bitmap Query: `" << query_expr << "` ---\n";
        std::cout << "  Total Matches: " << qr.total_matches
                  << " in " << qr.elapsed_micros << " us (first " << qr.doc_ids.size() << " doc_ids:";
        for (auto id : qr.doc_ids) std::cout << " " << id;
        std::cout << ")\n";
    }

    if (!pipe_expr.empty() && res.inverted_index) {
        const auto pr = log_engine::PipeQueryEngine::execute(pipe_expr, *res.inverted_index, log_path, 15);
        std::cout << "\n--- Pipe Query: `" << pipe_expr << "` ---\n";
        if (!pr.success) {
            std::cout << "  Error: " << pr.error_message << "\n";
        } else {
            std::cout << "  BitmapMatches=" << pr.bitmap_matches
                      << " | Scanned=" << pr.rows_scanned
                      << " | Elapsed=" << pr.elapsed_micros << " us\n";
            if (pr.is_aggregation) {
                for (const auto& row : pr.rows) {
                    std::cout << "  " << std::setw(24) << std::left << row.group_key
                              << " | " << pr.metric_label << "=" << row.value
                              << " (n=" << row.count << ")\n";
                }
            } else {
                for (const auto& sl : pr.sample_lines) {
                    std::cout << "  #" << sl.first << " " << sl.second << "\n";
                }
            }
        }
    }

    if (!trace_id.empty() && res.trace_index) {
        auto tl = res.trace_index->reconstruct(trace_id);
        std::cout << "\n--- Distributed Trace Reconstruction: `" << trace_id << "` ---\n";
        if (!tl) {
            std::cout << "  Trace not found.\n";
        } else {
            std::cout << "  Steps=" << tl->steps.size()
                      << " Span=" << tl->total_span_ms << "ms"
                      << " Bottleneck=[" << tl->bottleneck_service << ": " << tl->bottleneck_reason << "]\n";
            for (std::size_t i = 0; i < tl->steps.size(); ++i) {
                const auto& st = tl->steps[i];
                std::cout << "   " << (i == tl->bottleneck_step_index ? "* " : "  ")
                          << "[" << st.service << " " << st.route << " status=" << st.http_status
                          << " lat=" << st.latency_ms << "ms] " << st.redacted_line << "\n";
            }
        }
    }
}

void print_report_json(const log_engine::PipelineResult& res) {
    std::cout << std::fixed << std::setprecision(4);
    std::cout << "{\n";
    std::cout << "  \"simd_backend\": \"" << log_engine::simd_backend_name() << "\",\n";
    std::cout << "  \"file_size_bytes\": " << res.file_size_bytes << ",\n";
    std::cout << "  \"total_lines\": " << res.total_lines << ",\n";
    std::cout << "  \"error_lines\": " << res.error_lines << ",\n";
    std::cout << "  \"elapsed_seconds\": " << res.elapsed_seconds << ",\n";
    std::cout << "  \"throughput_gb_per_sec\": " << res.throughput_gb_per_sec << ",\n";
    std::cout << "  \"peak_rss_bytes\": " << res.peak_rss_bytes << ",\n";
    std::cout << "  \"cluster_count\": " << res.cluster_count << ",\n";
    std::cout << "  \"redacted_lines\": " << res.redaction_stats.lines_modified << ",\n";
    std::cout << "  \"incident_snapshot_count\": " << res.incident_snapshots.size() << ",\n";

    std::cout << "  \"top_clusters\": [\n";
    for (std::size_t i = 0; i < res.top_clusters.size(); ++i) {
        const auto& c = res.top_clusters[i];
        std::cout << "    {\"id\": " << c.id << ", \"count\": " << c.count
                  << ", \"is_error\": " << (c.is_error_signature ? "true" : "false")
                  << ", \"template\": ";
        print_json_escaped(std::cout, c.template_string());
        std::cout << "}" << (i + 1 < res.top_clusters.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n";

    std::cout << "  \"new_error_signatures\": [\n";
    for (std::size_t i = 0; i < res.new_error_signatures.size(); ++i) {
        const auto& s = res.new_error_signatures[i];
        std::cout << "    {\"cluster_id\": " << s.cluster_id
                  << ", \"timestamp_sec\": " << s.timestamp_sec
                  << ", \"service\": ";
        print_json_escaped(std::cout, s.service);
        std::cout << ", \"route\": ";
        print_json_escaped(std::cout, s.route);
        std::cout << ", \"template\": ";
        print_json_escaped(std::cout, s.template_str);
        std::cout << "}" << (i + 1 < res.new_error_signatures.size() ? "," : "") << "\n";
    }
    std::cout << "  ],\n";

    std::cout << "  \"anomaly_alerts\": [\n";
    for (std::size_t i = 0; i < res.anomaly_alerts.size(); ++i) {
        const auto& a = res.anomaly_alerts[i];
        std::cout << "    {\"type\": \"" << log_engine::anomaly_type_to_string(a.type) << "\""
                  << ", \"window_start_ts\": " << a.window_start_ts
                  << ", \"service\": ";
        print_json_escaped(std::cout, a.service);
        std::cout << ", \"route\": ";
        print_json_escaped(std::cout, a.route);
        std::cout << ", \"observed_total\": " << a.observed_total
                  << ", \"observed_errors\": " << a.observed_errors
                  << ", \"baseline_mean\": " << a.baseline_mean
                  << ", \"z_score\": " << a.z_score << "}"
                  << (i + 1 < res.anomaly_alerts.size() ? "," : "") << "\n";
    }
    std::cout << "  ]\n}\n";
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    const std::string cmd = argv[1];
    if (cmd == "chaos") {
        log_engine::ChaosReplayConfig ccfg;
        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--pace") {
                ccfg.pace_real_time = true;
            } else if (arg == "--rate" && i + 1 < argc) {
                ccfg.target_rate_lines_per_sec = std::stoull(argv[++i]);
            } else if (arg == "--lines-per-window" && i + 1 < argc) {
                ccfg.lines_per_window = static_cast<std::size_t>(std::stoull(argv[++i]));
            } else if (arg == "--scenario" && i + 1 < argc) {
                const std::string s = argv[++i];
                if (s == "all") ccfg.scenario = log_engine::ChaosScenario::All;
                else if (s == "memory_leak") ccfg.scenario = log_engine::ChaosScenario::MemoryLeakSlowdown;
                else if (s == "db_timeout") ccfg.scenario = log_engine::ChaosScenario::CascadingDbTimeout;
                else if (s == "brute_force") ccfg.scenario = log_engine::ChaosScenario::BruteForceIpBurst;
                else if (s == "silent_drop") ccfg.scenario = log_engine::ChaosScenario::SilentTrafficDrop;
                else {
                    std::cerr << "Unknown chaos scenario: " << s << "\n";
                    return 1;
                }
            } else {
                std::cerr << "Unknown chaos option: " << arg << "\n";
                return 1;
            }
        }

        const auto rep = log_engine::ChaosReplayEngine::run(ccfg);
        std::cout << std::fixed << std::setprecision(2);
        std::cout << "=== Deterministic Chaos & Log-Replay Suite ===\n";
        std::cout << "Lines Replayed         : " << rep.total_lines_replayed << "\n";
        std::cout << "Elapsed Time           : " << rep.elapsed_seconds << " s\n";
        std::cout << "Achieved Replay Rate   : " << rep.achieved_lines_per_sec << " lines/sec\n";
        std::cout << "Warmup False Positives : " << rep.warmup_false_positives << "\n\n";
        for (const auto& d : rep.detections) {
            std::cout << "  [" << (d.detected ? "DETECTED" : "MISSED  ") << "] "
                      << std::setw(22) << std::left << d.scenario_name
                      << " | latency=" << d.detection_latency_ms << " ms"
                      << " | " << d.details << "\n";
        }
        return 0;
    }

    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    const std::string path = argv[2];

    log_engine::PipelineConfig cfg;
    bool json_out = false;
    std::size_t gen_mb = 64;
    std::uint64_t gen_seed = 42;
    std::string query_expr;
    std::string pipe_expr;
    std::string trace_id;
    std::uint16_t port = 8080;

    for (int i = 3; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--json") {
            json_out = true;
        } else if (arg == "--no-redact") {
            cfg.enable_redaction = false;
        } else if (arg == "--no-index") {
            cfg.enable_inverted_index = false;
        } else if (arg == "--no-trace") {
            cfg.enable_trace_index = false;
        } else if (arg == "--webhook-live") {
            cfg.webhook_live_post = true;
        } else if (arg == "--mode" && i + 1 < argc) {
            const std::string m = argv[++i];
            if (m == "spsc") cfg.mode = log_engine::PipelineMode::Spsc;
            else if (m == "mpmc") cfg.mode = log_engine::PipelineMode::Mpmc;
            else if (m == "single") cfg.mode = log_engine::PipelineMode::SingleThread;
            else {
                std::cerr << "Unknown mode: " << m << "\n";
                return 1;
            }
        } else if (arg == "--workers" && i + 1 < argc) {
            cfg.worker_threads = static_cast<std::size_t>(std::stoull(argv[++i]));
        } else if (arg == "--window" && i + 1 < argc) {
            cfg.anomaly.window_seconds = std::stoll(argv[++i]);
        } else if (arg == "--z-threshold" && i + 1 < argc) {
            cfg.anomaly.z_threshold = std::stod(argv[++i]);
        } else if (arg == "--alpha" && i + 1 < argc) {
            cfg.anomaly.ewma_alpha = std::stod(argv[++i]);
        } else if (arg == "--sim" && i + 1 < argc) {
            cfg.drain.sim_threshold = std::stod(argv[++i]);
        } else if (arg == "--sqlite" && i + 1 < argc) {
            cfg.sqlite_db_path = argv[++i];
        } else if (arg == "--tiered-dir" && i + 1 < argc) {
            cfg.tiered_storage_dir = argv[++i];
        } else if (arg == "--webhook" && i + 1 < argc) {
            cfg.webhook_url = argv[++i];
        } else if (arg == "--query" && i + 1 < argc) {
            query_expr = argv[++i];
        } else if (arg == "--pipe" && i + 1 < argc) {
            pipe_expr = argv[++i];
        } else if (arg == "--trace" && i + 1 < argc) {
            trace_id = argv[++i];
        } else if (arg == "--index-budget-mb" && i + 1 < argc) {
            cfg.inverted_index.max_memory_bytes =
                static_cast<std::size_t>(std::stoull(argv[++i])) * 1024ULL * 1024ULL;
        } else if (arg == "--port" && i + 1 < argc) {
            port = static_cast<std::uint16_t>(std::stoul(argv[++i]));
        } else if (arg == "--size-mb" && i + 1 < argc) {
            gen_mb = static_cast<std::size_t>(std::stoull(argv[++i]));
        } else if (arg == "--seed" && i + 1 < argc) {
            gen_seed = std::stoull(argv[++i]);
        } else {
            std::cerr << "Unknown or incomplete option: " << arg << "\n";
            return 1;
        }
    }

    try {
        if (cmd == "analyze") {
            const auto res = log_engine::run_pipeline(path, cfg);
            if (json_out) {
                print_report_json(res);
            } else {
                print_report_text(res, cfg.mode, path, query_expr, pipe_expr, trace_id);
            }
            return 0;
        }
        if (cmd == "tail") {
            std::atomic<bool> stop{false};
            log_engine::BackpressureConfig bp;
            const auto res = log_engine::run_live_tail(path, cfg, bp, stop, 40);
            print_report_text(res, log_engine::PipelineMode::SingleThread, path, query_expr, pipe_expr, trace_id);
            return 0;
        }
        if (cmd == "serve") {
            const auto res = log_engine::run_pipeline(path, cfg);
            print_report_text(res, cfg.mode, path, query_expr, pipe_expr, trace_id);
            log_engine::WebUiServer server(res, path);
            server.serve(port);
            return 0;
        }
        if (cmd == "bench") {
            const auto cmp = log_engine::run_benchmark_comparison(path, cfg);
            std::cout << std::fixed << std::setprecision(3);
            std::cout << "=== Benchmark Comparison (" << log_engine::simd_backend_name() << ") ===\n";
            std::cout << "File Size                 : " << bytes_to_mb(cmp.file_size_bytes) << " MB\n";
            std::cout << "Total Lines               : " << cmp.total_lines << "\n";
            std::cout << "1. mmap + SIMD scan only  : " << cmp.mmap_simd_scan_sec << " s ("
                      << cmp.mmap_simd_scan_gb_s << " GB/s)\n";
            std::cout << "2. mmap + SIMD + SPSC     : " << cmp.spsc_pipeline_sec << " s ("
                      << cmp.spsc_pipeline_gb_s << " GB/s, Peak RSS: "
                      << bytes_to_mb(cmp.spsc_peak_rss_bytes) << " MB)\n";
            std::cout << "3. mmap + SIMD + MPMC     : " << cmp.mpmc_pipeline_sec << " s ("
                      << cmp.mpmc_pipeline_gb_s << " GB/s, Peak RSS: "
                      << bytes_to_mb(cmp.mpmc_peak_rss_bytes) << " MB)\n";
            std::cout << "4. std::ifstream getline  : " << cmp.ifstream_getline_sec << " s ("
                      << cmp.ifstream_getline_gb_s << " GB/s, Peak RSS: "
                      << bytes_to_mb(cmp.ifstream_peak_rss_bytes) << " MB)\n";
            return 0;
        }
        if (cmd == "generate") {
            log_engine::generate_synthetic_log_file(path, gen_mb, gen_seed);
            std::cout << "Generated ~" << gen_mb << " MB synthetic log file at: " << path << "\n";
            return 0;
        }
        print_usage(argv[0]);
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 2;
    }
}
