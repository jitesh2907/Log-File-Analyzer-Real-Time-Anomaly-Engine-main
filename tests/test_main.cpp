#include "log_engine/anomaly_detector.hpp"
#include "log_engine/blackbox_buffer.hpp"
#include "log_engine/chaos_replay.hpp"
#include "log_engine/drain.hpp"
#include "log_engine/hdr_histogram.hpp"
#include "log_engine/incident_store.hpp"
#include "log_engine/inverted_index.hpp"
#include "log_engine/live_tailer.hpp"
#include "log_engine/log_record.hpp"
#include "log_engine/mapped_file.hpp"
#include "log_engine/pii_redactor.hpp"
#include "log_engine/pipe_query.hpp"
#include "log_engine/pipeline.hpp"
#include "log_engine/ring_buffer.hpp"
#include "log_engine/roaring_bitmap.hpp"
#include "log_engine/root_cause.hpp"
#include "log_engine/sigma_ids.hpp"
#include "log_engine/simd_scanner.hpp"
#include "log_engine/tiered_storage.hpp"
#include "log_engine/trace_index.hpp"
#include "log_engine/web_ui.hpp"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

#define REQUIRE(cond)                                                                      \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::cerr << "TEST FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond    \
                      << "\n";                                                             \
            std::exit(1);                                                                  \
        }                                                                                  \
    } while (0)

namespace {

using namespace log_engine;

void test_simd_scanner() {
    const std::string data =
        "line one\n"
        "line two\r\n"
        "line three without trailing newline";

    REQUIRE(count_newlines_simd(data.data(), data.size()) == 2);

    SimdLineCursor cursor(data);
    std::vector<std::string> lines;
    std::string_view sv;
    while (cursor.next(sv)) {
        lines.emplace_back(sv);
    }
    REQUIRE(lines.size() == 3);
    REQUIRE(lines[0] == "line one");
    REQUIRE(lines[1] == "line two");
    REQUIRE(lines[2] == "line three without trailing newline");

    // Verify large buffer > 64 bytes (exercises AVX2 32-byte and SSE2 16-byte loops)
    std::string big;
    for (int i = 0; i < 200; ++i) {
        big += "2026-12-08T08:00:01Z INFO service=test route=/ping status=200 ok " + std::to_string(i) + "\n";
    }
    REQUIRE(count_newlines_simd(big.data(), big.size()) == 200);
    SimdLineCursor big_cur(big);
    int cnt = 0;
    while (big_cur.next(sv)) {
        REQUIRE(!sv.empty());
        ++cnt;
    }
    REQUIRE(cnt == 200);
    std::cout << "[PASS] test_simd_scanner (" << simd_backend_name() << ")\n";
}

void test_spsc_and_mpmc_ring_buffers() {
    // SPSC correctness
    {
        SpscRingBuffer<int, 64> spsc;
        constexpr int N = 50000;
        int sum_prod = 0;
        int sum_cons = 0;

        std::thread prod([&]() {
            for (int i = 1; i <= N; ++i) {
                sum_prod += i;
                while (!spsc.try_push(i)) {
                    std::this_thread::yield();
                }
            }
        });

        int count = 0;
        while (count < N) {
            int val = 0;
            if (spsc.try_pop(val)) {
                sum_cons += val;
                ++count;
            } else {
                std::this_thread::yield();
            }
        }
        prod.join();
        REQUIRE(sum_prod == sum_cons);
        REQUIRE(spsc.empty());
    }

    // MPMC multi-producer multi-consumer correctness
    {
        MpmcRingBuffer<int, 128> mpmc;
        constexpr int kProducers = 3;
        constexpr int kConsumers = 3;
        constexpr int kPerProducer = 10000;
        std::atomic<long long> consumed_sum{0};
        std::atomic<int> consumed_count{0};

        std::vector<std::thread> producers;
        for (int p = 0; p < kProducers; ++p) {
            producers.emplace_back([&, p]() {
                for (int i = 1; i <= kPerProducer; ++i) {
                    int val = p * kPerProducer + i;
                    while (!mpmc.try_push(val)) {
                        std::this_thread::yield();
                    }
                }
            });
        }

        std::vector<std::thread> consumers;
        for (int c = 0; c < kConsumers; ++c) {
            consumers.emplace_back([&]() {
                for (;;) {
                    int val = 0;
                    if (mpmc.try_pop(val)) {
                        consumed_sum.fetch_add(val, std::memory_order_relaxed);
                        consumed_count.fetch_add(1, std::memory_order_relaxed);
                    } else if (consumed_count.load(std::memory_order_acquire) >= kProducers * kPerProducer) {
                        break;
                    } else {
                        std::this_thread::yield();
                    }
                }
            });
        }

        for (auto& t : producers) t.join();
        for (auto& t : consumers) t.join();

        const long long total_n = static_cast<long long>(kProducers) * kPerProducer;
        const long long expected_sum = total_n * (total_n + 1) / 2;
        REQUIRE(consumed_count.load() == kProducers * kPerProducer);
        REQUIRE(consumed_sum.load() == expected_sum);
    }

    std::cout << "[PASS] test_spsc_and_mpmc_ring_buffers\n";
}

void test_drain_clustering_and_new_error_signatures() {
    DrainParser drain;

    // 1. Dynamic IDs (numbers, pod IDs, IPs, UUIDs) should collapse into canonical templates
    const std::string l1 = "2026-12-08T08:00:01Z ERROR service=checkout route=/api/v1/checkout status=503 User 4921 failed checkout on pod-7a";
    const std::string l2 = "2026-12-08T08:00:02Z ERROR service=checkout route=/api/v1/checkout status=503 User 8832 failed checkout on pod-2c";
    const std::string l3 = "2026-12-08T08:00:03Z INFO service=auth route=/login status=200 Login from 10.0.1.42 uuid 550e8400-e29b-41d4-a716-446655440000 ok";
    const std::string l4 = "2026-12-08T08:00:04Z INFO service=auth route=/login status=200 Login from 192.168.5.9 uuid 123e4567-e89b-12d3-a456-426614174000 ok";

    auto r1 = drain.parse(parse_log_record(l1), l1);
    auto r2 = drain.parse(parse_log_record(l2), l2);
    auto r3 = drain.parse(parse_log_record(l3), l3);
    auto r4 = drain.parse(parse_log_record(l4), l4);

    REQUIRE(r1.created_new_cluster);
    REQUIRE(r1.triggered_new_error_signature);  // Brand-New Error Signature on first occurrence!
    REQUIRE(!r2.created_new_cluster);
    REQUIRE(!r2.triggered_new_error_signature);
    REQUIRE(r1.cluster_id == r2.cluster_id);

    REQUIRE(r3.created_new_cluster);
    REQUIRE(!r3.triggered_new_error_signature);  // INFO line should NOT trigger error signature alert
    REQUIRE(r3.cluster_id == r4.cluster_id);

    // 2. Rare brand-new error signature (only 3 occurrences) must be surfaced immediately
    for (int i = 0; i < 3; ++i) {
        std::string rare = "2026-12-08T08:05:0" + std::to_string(i) +
                           "Z FATAL service=payment route=/pay status=500 Deadlock on shard " + std::to_string(i);
        auto rr = drain.parse(parse_log_record(rare), rare);
        if (i == 0) {
            REQUIRE(rr.triggered_new_error_signature);
        } else {
            REQUIRE(!rr.triggered_new_error_signature);
        }
    }

    REQUIRE(drain.cluster_count() == 3);
    REQUIRE(drain.new_error_signatures().size() == 2);
    REQUIRE(drain.clusters()[0]->template_string() == "User <*> failed checkout on <*>");
    REQUIRE(drain.clusters()[1]->template_string() == "Login from <*> uuid <*> ok");
    REQUIRE(drain.clusters()[2]->template_string() == "Deadlock on shard <*>");

    std::cout << "[PASS] test_drain_clustering_and_new_error_signatures\n";
}

void test_adaptive_ewma_zscore_and_dead_man() {
    AnomalyConfig cfg;
    cfg.window_seconds = 60;
    cfg.ewma_alpha = 0.25;
    cfg.z_threshold = 3.0;
    cfg.min_warmup_windows = 6;
    cfg.min_error_stddev = 0.5;
    cfg.min_error_count_to_alert = 2;
    cfg.min_active_traffic = 5.0;
    cfg.dead_man_windows = 1;

    AnomalyDetector detector(cfg);
    const std::int64_t base_ts = 1796688000;

    // Warmup: 8 minutes of normal traffic
    // - checkout peak traffic has ~100 req/min and ~10-12 errors/min (varying)
    // - auth 3am route has ~20 req/min and 0 errors/min
    for (int m = 0; m < 8; ++m) {
        const std::int64_t ts = base_ts + m * 60;
        const std::uint64_t checkout_errs = (m % 2 == 0) ? 10 : 12;
        detector.observe_batch(ts, "checkout", "/pay", 100, checkout_errs);
        detector.observe_batch(ts, "auth", "/login", 20, 0);
    }

    // Window 8:
    // - checkout has 13 errors (slightly above ~11, should NOT alert -> prevents alert fatigue!)
    // - auth has just 4 errors (at 3am baseline=0, z = 4 / 0.5 = 8.0 > 3 -> SHOULD alert!)
    detector.observe_batch(base_ts + 8 * 60, "checkout", "/pay", 100, 13);
    detector.observe_batch(base_ts + 8 * 60, "auth", "/login", 20, 4);

    // Window 9:
    // - checkout has 45 errors (major spike > 3 sigma -> SHOULD alert!)
    // - auth drops to 0 total traffic (Dead-Man / Silent Drop -> SHOULD alert!)
    detector.observe_batch(base_ts + 9 * 60, "checkout", "/pay", 100, 45);
    detector.flush();

    const auto& alerts = detector.alerts();
    bool saw_auth_3am_spike = false;
    bool saw_checkout_spike = false;
    bool saw_auth_dead_man = false;
    bool saw_false_checkout_at_win8 = false;

    for (const auto& a : alerts) {
        if (a.service == "checkout" && a.window_start_ts == base_ts + 8 * 60) {
            saw_false_checkout_at_win8 = true;
        }
        if (a.service == "auth" && a.type == AnomalyType::ErrorSpikeZScore &&
            a.window_start_ts == base_ts + 8 * 60) {
            saw_auth_3am_spike = true;
            REQUIRE(a.z_score > 3.0);
        }
        if (a.service == "checkout" && a.type == AnomalyType::ErrorSpikeZScore &&
            a.window_start_ts == base_ts + 9 * 60) {
            saw_checkout_spike = true;
            REQUIRE(a.z_score > 3.0);
        }
        if (a.service == "auth" && a.type == AnomalyType::DeadManSilentDrop &&
            a.window_start_ts == base_ts + 9 * 60) {
            saw_auth_dead_man = true;
            REQUIRE(a.observed_total == 0);
        }
    }

    REQUIRE(!saw_false_checkout_at_win8);
    REQUIRE(saw_auth_3am_spike);
    REQUIRE(saw_checkout_spike);
    REQUIRE(saw_auth_dead_man);

    std::cout << "[PASS] test_adaptive_ewma_zscore_and_dead_man\n";
}

void test_end_to_end_mmap_pipeline() {
    const auto tmp_path = std::filesystem::temp_directory_path() / "log_engine_e2e_test.log";
    generate_synthetic_log_file(tmp_path.string(), 4 /* MB */, 123);

    PipelineConfig spsc_cfg;
    spsc_cfg.mode = PipelineMode::Spsc;
    const auto spsc_res = run_pipeline(tmp_path.string(), spsc_cfg);

    PipelineConfig mpmc_cfg;
    mpmc_cfg.mode = PipelineMode::Mpmc;
    mpmc_cfg.worker_threads = 4;
    const auto mpmc_res = run_pipeline(tmp_path.string(), mpmc_cfg);

    REQUIRE(spsc_res.total_lines > 10000);
    REQUIRE(spsc_res.total_lines == mpmc_res.total_lines);
    REQUIRE(spsc_res.error_lines == mpmc_res.error_lines);
    REQUIRE(spsc_res.cluster_count <= 10);  // Millions/thousands of lines compressed to ~6 templates!
    REQUIRE(!spsc_res.new_error_signatures.empty());
    REQUIRE(!mpmc_res.new_error_signatures.empty());
    for (const auto& sig : mpmc_res.new_error_signatures) {
        REQUIRE(!sig.service.empty());
        REQUIRE(!sig.route.empty());
    }
    REQUIRE(!spsc_res.anomaly_alerts.empty());

    bool has_zscore_spike = false;
    bool has_dead_man = false;
    for (const auto& a : spsc_res.anomaly_alerts) {
        if (a.type == AnomalyType::ErrorSpikeZScore) has_zscore_spike = true;
        if (a.type == AnomalyType::DeadManSilentDrop) has_dead_man = true;
    }
    REQUIRE(has_zscore_spike);
    REQUIRE(has_dead_man);

    std::filesystem::remove(tmp_path);
    std::cout << "[PASS] test_end_to_end_mmap_pipeline (lines=" << spsc_res.total_lines
              << ", clusters=" << spsc_res.cluster_count
              << ", alerts=" << spsc_res.anomaly_alerts.size() << ")\n";
}

void test_pii_redaction_pipeline() {
    PiiRedactor redactor;
    RedactionStats stats;
    std::string out;

    // 1. Clean line hits zero-copy fast path (returns false)
    REQUIRE(!redactor.redact("2026-12-08T08:00:01Z INFO service=auth ok request_id=42", out, &stats));

    // 2. JWT + Bearer + Stripe sk-live + Email + IPv4 + Valid Luhn CC + password=
    const std::string dirty =
        "2026-12-08T08:00:01Z ERROR service=payments route=/pay status=500 "
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U "
        "key=sk-live-abcdef1234567890 user=alice@example.com ip=192.168.10.25 "
        "card=4532-0151-1283-0366 password=supersecret";

    const bool changed = redactor.redact(dirty, out, &stats);
    REQUIRE(changed);
    REQUIRE(out.find("sk-live-***") != std::string::npos);
    REQUIRE(out.find("abcdef1234567890") == std::string::npos);
    REQUIRE(out.find("Bearer ***") != std::string::npos);
    REQUIRE(out.find("eyJzdWI") == std::string::npos);
    REQUIRE(out.find("email:") != std::string::npos);
    REQUIRE(out.find("alice@example.com") == std::string::npos);
    REQUIRE(out.find("ip:") != std::string::npos);
    REQUIRE(out.find("192.168.10.25") == std::string::npos);
    REQUIRE(out.find("[REDACTED:CC]") != std::string::npos);
    REQUIRE(out.find("4532-0151-1283-0366") == std::string::npos);
    REQUIRE(out.find("password=***") != std::string::npos);
    REQUIRE(out.find("supersecret") == std::string::npos);

    // 3. Non-Luhn 16-digit ID should NOT be redacted as a credit card
    std::string non_cc_out;
    const std::string non_cc = "2026-12-08T08:00:01Z INFO order_id=1234567890123456 ok";
    REQUIRE(!redactor.redact(non_cc, non_cc_out, &stats));

    std::cout << "[PASS] test_pii_redaction_pipeline\n";
}

void test_roaring_bitmaps_and_inverted_index() {
    // 1. RoaringBitmap Array, Bitset (>4096), RunContainer RLE, and AND/OR
    RoaringBitmap a, b;
    for (std::uint32_t i = 0; i < 20000; ++i) {
        a.add(i);
        if (i % 2 == 0) b.add(i);
    }
    a.run_optimize();
    REQUIRE(a.cardinality() == 20000);
    REQUIRE(a.memory_bytes() < 256);  // Contiguous run compressed into tiny RunContainer!

    RoaringBitmap c = a & b;
    REQUIRE(c.cardinality() == 10000);
    REQUIRE(c.contains(100));
    REQUIRE(!c.contains(101));

    // Regression: uniting RunContainer with interleaved earlier IDs must preserve all elements
    RoaringBitmap r_hi, r_lo;
    for (std::uint32_t i = 500; i < 600; ++i) r_hi.add(i);
    r_hi.run_optimize();
    for (std::uint32_t i = 100; i < 200; ++i) r_lo.add(i);
    r_lo.run_optimize();
    RoaringBitmap r_merged = r_hi | r_lo;
    REQUIRE(r_merged.cardinality() == 200);
    REQUIRE(r_merged.contains(150));
    REQUIRE(r_merged.contains(550));

    // 2. Memory-Budgeted Inverted Index multi-keyword query
    InvertedIndexConfig cfg;
    cfg.max_memory_bytes = 2 * 1024 * 1024;
    InvertedIndex idx(cfg);

    const std::vector<std::string> docs = {
        "2026-12-08T08:00:01Z ERROR service=payments route=/pay status=503 region=ap-south db timeout",
        "2026-12-08T08:00:02Z INFO service=payments route=/pay status=200 region=ap-south ok",
        "2026-12-08T08:00:03Z ERROR service=payments route=/pay status=500 region=us-east-1 timeout",
        "2026-12-08T08:00:04Z ERROR service=payments route=/refund status=502 region=ap-south gateway fail",
        "2026-12-08T08:00:05Z ERROR service=auth route=/login status=500 region=ap-south fail"
    };
    for (std::uint32_t i = 0; i < docs.size(); ++i) {
        idx.add_document(i, parse_log_record(docs[i]), docs[i]);
    }
    idx.optimize();

    auto qr = idx.query("level:ERROR AND service:payments AND region:ap-south");
    REQUIRE(qr.total_matches == 2);
    REQUIRE(qr.doc_ids.size() == 2);
    REQUIRE(qr.doc_ids[0] == 0);
    REQUIRE(qr.doc_ids[1] == 3);

    std::cout << "[PASS] test_roaring_bitmaps_and_inverted_index (query=" << qr.elapsed_micros << "us)\n";
}

void test_trace_correlation_and_reconstruction() {
    TraceIndex traces;
    const std::vector<std::string> raw = {
        // Deliberately ingest out-of-order across 4 microservices
        "2026-12-08T08:10:00.250Z ERROR service=db-proxy route=/sql/charge status=504 trace_id=tr-fail-99 latency_ms=210.5 Lock wait timeout",
        "2026-12-08T08:10:00.010Z INFO service=api-gateway route=/checkout status=200 trace_id=tr-fail-99 latency_ms=4.2 Incoming request",
        "2026-12-08T08:10:00.035Z ERROR service=payment-worker route=/charge status=503 trace_id=tr-fail-99 latency_ms=220.0 Downstream error",
        "2026-12-08T08:10:00.020Z INFO service=auth-service route=/verify status=200 trace_id=tr-fail-99 latency_ms=8.1 Token valid"
    };

    for (std::uint32_t i = 0; i < raw.size(); ++i) {
        traces.observe(i, parse_log_record(raw[i]), raw[i]);
    }

    auto tl = traces.reconstruct("tr-fail-99");
    REQUIRE(tl.has_value());
    REQUIRE(tl->steps.size() == 4);
    REQUIRE(tl->has_error);
    // Chronological order verified:
    REQUIRE(tl->steps[0].service == "api-gateway");
    REQUIRE(tl->steps[1].service == "auth-service");
    REQUIRE(tl->steps[2].service == "payment-worker");
    REQUIRE(tl->steps[3].service == "db-proxy");
    REQUIRE(tl->bottleneck_service == "payment-worker");
    REQUIRE(tl->bottleneck_step_index == 2);

    std::cout << "[PASS] test_trace_correlation_and_reconstruction\n";
}

void test_blackbox_snapshots_sqlite_and_webhooks() {
    const auto tmp_log = std::filesystem::temp_directory_path() / "log_engine_enterprise_test.log";
    const auto tmp_db = std::filesystem::temp_directory_path() / "log_engine_incidents_test.db";
    std::filesystem::remove(tmp_db);

    {
        std::ofstream ofs(tmp_log);
        const std::int64_t base_ts = 1796688000;
        // 8 normal windows with routine INFO/DEBUG logs + leaked email/secret on one line
        for (int m = 0; m < 8; ++m) {
            for (int k = 0; k < 10; ++k) {
                ofs << (base_ts + m * 60 + k)
                    << " INFO service=checkout route=/api/v1/checkout status=200 region=ap-south "
                    << "trace_id=tr-ok-" << m << "-" << k << " latency_ms=12.0 "
                    << "User " << (1000 + k) << " email=user" << k << "@example.com ok\n";
            }
        }
        // Window 8: sudden error spike + secret + trace
        for (int k = 0; k < 6; ++k) {
            ofs << (base_ts + 8 * 60 + k)
                << " ERROR service=checkout route=/api/v1/checkout status=503 region=ap-south "
                << "trace_id=tr-err-" << k << " latency_ms=890.0 "
                << "Checkout failed key=sk-live-secret12345678\n";
        }
    }

    PipelineConfig cfg;
    cfg.mode = PipelineMode::Spsc;
    cfg.anomaly.window_seconds = 60;
    cfg.anomaly.min_warmup_windows = 6;
    cfg.sqlite_db_path = tmp_db.string();
    cfg.webhook_url = "https://hooks.example.invalid/services/test";
    cfg.webhook_live_post = false;  // Capture JSON payload without external network call

    const auto res = run_pipeline(tmp_log.string(), cfg);
    REQUIRE(res.redaction_stats.lines_modified > 0);
    REQUIRE(res.redaction_stats.api_keys_masked >= 6);
    REQUIRE(res.redaction_stats.emails_hashed >= 80);
    REQUIRE(!res.incident_snapshots.empty());
    REQUIRE(res.webhook_history.size() == res.incident_snapshots.size());
    REQUIRE(res.webhook_history[0].json_payload.find("sk-live-***") != std::string::npos);
    REQUIRE(res.webhook_history[0].json_payload.find("secret12345678") == std::string::npos);

    // Verify SQLite persistence and zero leaked PII inside SQLite context logs
    SqliteIncidentStore store;
    store.open(tmp_db.string());
    REQUIRE(store.count_incidents() == res.incident_snapshots.size());
    REQUIRE(store.count_context_logs() > 0);
    auto stored = store.list_incidents(10);
    REQUIRE(!stored.empty());
    for (const auto& ctx : stored[0].context_lines) {
        REQUIRE(ctx.redacted_line.find("secret12345678") == std::string::npos);
        REQUIRE(ctx.redacted_line.find("@example.com") == std::string::npos);
    }
    store.close();

    // Verify Web UI HTTP API endpoints
    WebUiServer ui(res, tmp_log.string());
    const std::string html_resp = ui.handle_http_request("GET / HTTP/1.1\r\n");
    REQUIRE(html_resp.find("200 OK") != std::string::npos);
    const std::string q_resp = ui.handle_http_request("GET /api/query?q=level%3AERROR+AND+service%3Acheckout HTTP/1.1\r\n");
    REQUIRE(q_resp.find("\"total_matches\":6") != std::string::npos);
    const std::string tr_resp = ui.handle_http_request("GET /api/trace?id=tr-err-0 HTTP/1.1\r\n");
    REQUIRE(tr_resp.find("\"found\":true") != std::string::npos);

    std::filesystem::remove(tmp_log);
    std::filesystem::remove(tmp_db);
    std::cout << "[PASS] test_blackbox_snapshots_sqlite_and_webhooks\n";
}

void test_hdr_histogram_percentiles() {
    EndpointLatencyTracker tracker(60);
    const std::int64_t t0 = 1796688000;
    // 1000 samples: 950 at 10ms, 40 at 200ms, 9 at 800ms, 1 at 1500ms
    for (int i = 0; i < 1000; ++i) {
        double lat = 10.0;
        if (i >= 999) lat = 1500.0;
        else if (i >= 990) lat = 800.0;
        else if (i >= 950) lat = 200.0;
        tracker.observe(t0 + (i % 60), "checkout", "/pay", lat);
    }

    auto slice = tracker.query_slice("checkout", "/pay", t0, t0 + 59);
    REQUIRE(slice.count == 1000);
    REQUIRE(slice.p50_ms >= 9.5 && slice.p50_ms <= 10.5);
    REQUIRE(slice.p95_ms >= 9.5 && slice.p95_ms <= 205.0);
    REQUIRE(slice.p99_ms >= 195.0 && slice.p99_ms <= 810.0);
    REQUIRE(slice.p999_ms >= 790.0 && slice.p999_ms <= 1520.0);
    REQUIRE(slice.max_ms >= 1495.0 && slice.max_ms <= 1505.0);

    HdrHistogram h;
    REQUIRE(h.memory_bytes() < 64 * 1024);

    std::cout << "[PASS] test_hdr_histogram_percentiles (p50=" << slice.p50_ms
              << "ms, p99=" << slice.p99_ms << "ms, p99.9=" << slice.p999_ms << "ms)\n";
}

void test_root_cause_attribution() {
    RootCauseAnalyzer rca(60);
    const std::int64_t base_ts = 1796688000;

    // Baseline windows: version=v2.4.0 across node-01..node-03
    for (int m = 0; m < 5; ++m) {
        for (int i = 0; i < 40; ++i) {
            std::string line = std::to_string(base_ts + m * 60 + i) +
                               " INFO service=checkout route=/pay status=200 version=v2.4.0 host=node-0" +
                               std::to_string((i % 3) + 1) + " region=ap-south ok";
            rca.observe(parse_log_record(line));
        }
    }

    // Deploy marker right before window 5
    const std::string dep = std::to_string(base_ts + 5 * 60 - 5) +
                            " INFO service=checkout route=/deploy DEPLOY version=v2.4.1 node=node-04";
    rca.observe(parse_log_record(dep));

    // Window 5 outage: 95% of errors are version=v2.4.1 on host=node-04
    for (int i = 0; i < 95; ++i) {
        const std::string err = std::to_string(base_ts + 5 * 60 + 10) +
                                " ERROR service=checkout route=/pay status=503 version=v2.4.1 host=node-04 region=ap-south fail";
        rca.observe(parse_log_record(err));
    }
    for (int i = 0; i < 5; ++i) {
        const std::string err = std::to_string(base_ts + 5 * 60 + 12) +
                                " ERROR service=checkout route=/pay status=503 version=v2.4.0 host=node-01 region=ap-south fail";
        rca.observe(parse_log_record(err));
    }

    AnomalyAlert alert;
    alert.type = AnomalyType::ErrorSpikeZScore;
    alert.window_start_ts = base_ts + 5 * 60;
    alert.window_end_ts = base_ts + 6 * 60;
    alert.service = "checkout";
    alert.route = "/pay";

    const RootCauseReport rep = rca.attribute_anomaly(alert);
    REQUIRE(rep.correlated_deploy.find("DEPLOY version=v2.4.1") != std::string::npos);
    REQUIRE(!rep.top_contributors.empty());
    bool saw_v241_or_node04 = false;
    for (const auto& c : rep.top_contributors) {
        if ((c.dimension == "version" && c.value == "v2.4.1") ||
            (c.dimension == "host" && c.value == "node-04")) {
            REQUIRE(c.error_share >= 0.90);
            REQUIRE(c.lift > 5.0);
            saw_v241_or_node04 = true;
        }
    }
    REQUIRE(saw_v241_or_node04);
    std::cout << "[PASS] test_root_cause_attribution (" << rep.human_summary << ")\n";
}

void test_sigma_lite_ids_rules() {
    SigmaLiteEngine ids;
    const std::int64_t ts = 1796688000;

    // 1. Credential Stuffing: 22 failed logins across 8 distinct usernames from 1 IP in 60s
    for (int i = 0; i < 22; ++i) {
        std::string l = std::to_string(ts + i) +
                        " WARN service=auth route=/api/v1/login status=401 source_ip=198.51.100.10 "
                        "user_id=u" + std::to_string(i % 8) + " Authentication failed";
        ids.observe(parse_log_record(l), l);
    }

    // 2. Scanner / Recon: 12 404/403 hits on sensitive paths from 198.51.100.55
    const std::vector<std::string> paths = {"/.env", "/admin", "/wp-login.php", "/.git/config"};
    for (int i = 0; i < 12; ++i) {
        std::string l = std::to_string(ts + 100 + i) +
                        " WARN service=gateway route=" + paths[i % paths.size()] +
                        " status=404 source_ip=198.51.100.55 not found";
        ids.observe(parse_log_record(l), l);
    }

    // 3. Data Exfiltration Spike: normal sessions ~40 KB, attacker session 15 MB in 60s
    for (int i = 0; i < 10; ++i) {
        std::string l = std::to_string(ts + 200 + i) +
                        " INFO service=api route=/export status=200 session=sess-ok-" +
                        std::to_string(i) + " bytes_out=40000 ok";
        ids.observe(parse_log_record(l), l);
    }
    std::string exfil = std::to_string(ts + 220) +
                        " INFO service=api route=/export status=200 session=sess-evil-99 bytes_out=15000000 dump";
    ids.observe(parse_log_record(exfil), exfil);

    bool saw_cred = false, saw_recon = false, saw_exfil = false;
    for (const auto& a : ids.alerts()) {
        if (a.rule == SecurityRuleKind::CredentialStuffing) saw_cred = true;
        if (a.rule == SecurityRuleKind::ScannerRecon) saw_recon = true;
        if (a.rule == SecurityRuleKind::DataExfiltrationSpike) saw_exfil = true;
    }
    REQUIRE(saw_cred);
    REQUIRE(saw_recon);
    REQUIRE(saw_exfil);
    std::cout << "[PASS] test_sigma_lite_ids_rules (alerts=" << ids.alerts().size() << ")\n";
}

void test_tiered_zstd_columnar_storage() {
    const auto dir = std::filesystem::temp_directory_path() / "log_engine_zcol_test";
    std::filesystem::remove_all(dir);

    TieredStorageConfig cfg;
    cfg.storage_dir = dir.string();
    cfg.segment_seconds = 900;  // 15 minutes
    TieredColumnarStore store(cfg);

    const std::int64_t b0 = 1796688000 - (1796688000 % 900);
    // Write 3 distinct 15-minute buckets (500 lines each)
    for (int b = 0; b < 3; ++b) {
        for (int i = 0; i < 500; ++i) {
            std::string line = std::to_string(b0 + b * 900 + (i % 800)) +
                               " INFO service=" + (b == 1 ? "payments" : "search") +
                               " route=/api/v1/op status=200 Processed item " + std::to_string(i);
            store.append(parse_log_record(line), line);
        }
    }
    store.flush();

    REQUIRE(store.segments().size() == 3);
    REQUIRE(store.compression_ratio() > 3.0);

    // Sparse min/max timestamp query targeting ONLY bucket 1
    auto qr = store.query_range(b0 + 900, b0 + 1799, "payments", 1000);
    REQUIRE(qr.total_segments == 3);
    REQUIRE(qr.segments_scanned == 1);
    REQUIRE(qr.segments_skipped == 2);
    REQUIRE(qr.rows.size() == 500);
    REQUIRE(qr.rows[0].service == "payments");

    std::filesystem::remove_all(dir);
    std::cout << "[PASS] test_tiered_zstd_columnar_storage (ratio=" << store.compression_ratio() << "x)\n";
}

void test_live_tail_rotation_and_backpressure() {
    const auto dir = std::filesystem::temp_directory_path() / "log_engine_tail_test";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    const auto active_path = dir / "app.log";
    const auto rotated_path = dir / "app.log.1";

    {
        std::ofstream ofs(active_path, std::ios::binary);
        ofs << "2026-12-08T08:00:01Z INFO service=web route=/ok status=200 line-1-old-inode\n";
    }

    BackpressureConfig bp;
    bp.soft_watermark_bytes = 1024;
    bp.hard_watermark_bytes = 4096;
    bp.sample_rate_at_soft = 4;

    LiveTailer tailer(active_path.string(), bp);
    std::vector<std::string> seen;
    auto cb = [&](std::string_view line) { seen.emplace_back(line); };

    REQUIRE(tailer.poll_once(cb, 0) == 1);
    REQUIRE(seen.back().find("line-1-old-inode") != std::string::npos);

    // Append final unread line to active file, then rotate active -> app.log.1 and create new app.log
    {
        std::ofstream ofs(active_path, std::ios::binary | std::ios::app);
        ofs << "2026-12-08T08:00:02Z ERROR service=web route=/err status=500 line-2-rotated-tail\n";
    }
    std::filesystem::rename(active_path, rotated_path);
    {
        std::ofstream ofs(active_path, std::ios::binary);
        ofs << "2026-12-08T08:00:03Z INFO service=web route=/ok status=200 line-3-new-inode\n";
    }

    const std::size_t drained = tailer.poll_once(cb, 0);
    REQUIRE(drained == 2);
    REQUIRE(tailer.stats().rotations_handled == 1);
    REQUIRE(tailer.stats().bytes_drained_from_rotated_inode > 0);
    REQUIRE(seen.size() == 3);
    REQUIRE(seen[1].find("line-2-rotated-tail") != std::string::npos);
    REQUIRE(seen[2].find("line-3-new-inode") != std::string::npos);

    // Verify backpressure drops routine INFO at hard watermark while admitting critical ERRORs
    BackpressureController bp_ctrl(bp);
    TailerStats st;
    const LogRecord info_rec = parse_log_record("2026-12-08T08:00:04Z INFO service=web route=/ok status=200 hi");
    const LogRecord err_rec = parse_log_record("2026-12-08T08:00:04Z ERROR service=web route=/err status=500 boom");
    int info_admitted = 0;
    int err_admitted = 0;
    for (int i = 0; i < 20; ++i) {
        if (bp_ctrl.should_admit(8192, info_rec, st)) ++info_admitted;
        if (bp_ctrl.should_admit(8192, err_rec, st)) ++err_admitted;
    }
    REQUIRE(info_admitted == 0);
    REQUIRE(err_admitted > 0);
    REQUIRE(st.lines_backpressure_dropped > 0);

    std::filesystem::remove_all(dir);
    std::cout << "[PASS] test_live_tail_rotation_and_backpressure\n";
}

void test_pipe_query_language() {
    const std::vector<std::string> docs = {
        "2026-12-08T08:00:01Z ERROR service=payment route=/checkout status=503 region=ap-south latency_ms=420 err_code=DB_TIMEOUT failed",
        "2026-12-08T08:00:02Z ERROR service=payment route=/checkout status=503 region=ap-south latency_ms=510 err_code=DB_TIMEOUT failed",
        "2026-12-08T08:00:03Z ERROR service=payment route=/checkout status=500 region=us-east-1 latency_ms=250 err_code=CARD_DECLINED failed",
        "2026-12-08T08:00:04Z INFO service=payment route=/checkout status=200 region=ap-south latency_ms=18 ok",
        "2026-12-08T08:00:05Z INFO service=payment route=/checkout status=200 region=us-east-1 latency_ms=22 ok",
        "2026-12-08T08:00:06Z ERROR service=payment route=/checkout status=503 region=eu-west-1 latency_ms=890 err_code=GATEWAY_502 failed"
    };

    InvertedIndex idx;
    for (std::uint32_t i = 0; i < docs.size(); ++i) {
        idx.add_document(i, parse_log_record(docs[i]), docs[i]);
    }
    idx.optimize();

    auto mem_scanner = [&](const RoaringBitmap& bm,
                           const std::function<void(std::uint32_t, std::string_view)>& on_doc) {
        bm.for_each([&](std::uint32_t id) {
            on_doc(id, docs[id]);
        });
    };

    // Query 1: service:payment level:ERROR | extract "err_code=(?P<code>\w+)" | top 5 code
    const auto r1 = PipeQueryEngine::execute_with_scanner(
        "service:payment level:ERROR | extract \"err_code=(?P<code>\\w+)\" | top 5 code",
        idx, mem_scanner);
    REQUIRE(r1.success);
    REQUIRE(r1.is_aggregation);
    REQUIRE(r1.bitmap_matches == 4);
    REQUIRE(r1.rows.size() == 3);
    REQUIRE(r1.rows[0].group_key == "DB_TIMEOUT");
    REQUIRE(r1.rows[0].count == 2);

    // Query 2: endpoint:/checkout | p99(latency_ms) by region
    const auto r2 = PipeQueryEngine::execute_with_scanner(
        "endpoint:/checkout | p99(latency_ms) by region",
        idx, mem_scanner);
    REQUIRE(r2.success);
    REQUIRE(r2.is_aggregation);
    REQUIRE(r2.rows.size() == 3);
    REQUIRE(r2.rows[0].group_key == "eu-west-1");
    REQUIRE(r2.rows[0].value >= 880.0);

    // Query 3: (level:ERROR OR level:INFO) AND service:payment | where latency_ms > 400 | count by region
    const auto r3 = PipeQueryEngine::execute_with_scanner(
        "(level:ERROR OR level:INFO) AND service:payment | where latency_ms > 400 | count by region",
        idx, mem_scanner);
    REQUIRE(r3.success);
    REQUIRE(r3.rows.size() == 2);
    REQUIRE(r3.rows[0].group_key == "ap-south");
    REQUIRE(r3.rows[0].count == 2);

    std::cout << "[PASS] test_pipe_query_language\n";
}

void test_chaos_replay_benchmark_suite() {
    ChaosReplayConfig cfg;
    cfg.scenario = ChaosScenario::All;
    cfg.warmup_windows = 8;
    cfg.lines_per_window = 1500;
    cfg.pace_real_time = false;

    const ChaosSuiteReport rep = ChaosReplayEngine::run(cfg);
    REQUIRE(rep.warmup_false_positives == 0);
    REQUIRE(rep.total_lines_replayed > 15000);
    REQUIRE(rep.achieved_lines_per_sec > 50000.0);
    REQUIRE(rep.detections.size() == 4);
    for (const auto& d : rep.detections) {
        REQUIRE(d.detected);
    }

    std::cout << "[PASS] test_chaos_replay_benchmark_suite (rate="
              << static_cast<long long>(rep.achieved_lines_per_sec)
              << " lines/sec, warmup_fp=0, 4/4 chaos scenarios caught)\n";
}

}  // namespace

int main() {
    test_simd_scanner();
    test_spsc_and_mpmc_ring_buffers();
    test_drain_clustering_and_new_error_signatures();
    test_adaptive_ewma_zscore_and_dead_man();
    test_end_to_end_mmap_pipeline();
    test_pii_redaction_pipeline();
    test_roaring_bitmaps_and_inverted_index();
    test_trace_correlation_and_reconstruction();
    test_blackbox_snapshots_sqlite_and_webhooks();
    test_hdr_histogram_percentiles();
    test_root_cause_attribution();
    test_sigma_lite_ids_rules();
    test_tiered_zstd_columnar_storage();
    test_live_tail_rotation_and_backpressure();
    test_pipe_query_language();
    test_chaos_replay_benchmark_suite();
    std::cout << "\nAll LogEngine tests PASSED.\n";
    return 0;
}
