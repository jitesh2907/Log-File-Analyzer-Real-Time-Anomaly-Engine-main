#include "log_engine/pipeline.hpp"

#include "log_engine/mapped_file.hpp"
#include "log_engine/metrics.hpp"
#include "log_engine/ring_buffer.hpp"
#include "log_engine/simd_scanner.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <map>
#include <memory>
#include <random>
#include <thread>
#include <unordered_map>

namespace log_engine {

namespace {

struct LineSpan {
    std::size_t offset = 0;
    std::uint32_t length = 0;
    std::uint32_t doc_id = 0;
};

struct LineBatch {
    static constexpr std::size_t kMaxSpans = 256;
    std::array<LineSpan, kMaxSpans> spans{};
    std::uint16_t count = 0;
    bool is_eof = false;
};

using Clock = std::chrono::steady_clock;

[[nodiscard]] double to_gb_per_sec(std::size_t bytes, double seconds) noexcept {
    if (seconds <= 0.0) return 0.0;
    constexpr double kBytesPerGB = 1024.0 * 1024.0 * 1024.0;
    return (static_cast<double>(bytes) / kBytesPerGB) / seconds;
}

void trigger_incident_from_alert(const AnomalyAlert& alert,
                                 BlackboxBuffer& blackbox,
                                 SqliteIncidentStore* store,
                                 WebhookDispatcher& dispatcher,
                                 std::vector<IncidentSnapshot>& out_snaps) {
    const std::string summary =
        std::string(anomaly_type_to_string(alert.type)) + " observed=" +
        std::to_string(alert.observed_errors) + "/" + std::to_string(alert.observed_total) +
        " baseline=" + std::to_string(alert.baseline_mean) +
        " z=" + std::to_string(alert.z_score);
    const double obs = (alert.type == AnomalyType::ErrorSpikeZScore)
                           ? static_cast<double>(alert.observed_errors)
                           : static_cast<double>(alert.observed_total);
    IncidentSnapshot snap = blackbox.freeze_snapshot(
        anomaly_type_to_string(alert.type),
        alert.window_end_ts,
        alert.service,
        alert.route,
        summary,
        alert.z_score,
        alert.baseline_mean,
        static_cast<std::uint64_t>(obs));
    if (store && store->is_open()) {
        store->save_snapshot(snap);
    }
    dispatcher.dispatch(snap);
    out_snaps.push_back(std::move(snap));
}

void populate_result(std::size_t file_size_bytes,
                     std::uint64_t total_lines,
                     std::uint64_t error_lines,
                     double elapsed_sec,
                     const DrainParser& drain,
                     const AnomalyDetector& anomaly,
                     const RedactionStats& red_stats,
                     std::shared_ptr<InvertedIndex> inv_index,
                     std::shared_ptr<TraceIndex> tr_index,
                     std::vector<IncidentSnapshot> snaps,
                     std::vector<WebhookRecord> webhooks,
                     std::shared_ptr<EndpointLatencyTracker> lat_tracker,
                     const RootCauseAnalyzer* rca,
                     std::vector<SecurityAlert> sec_alerts,
                     std::shared_ptr<TieredColumnarStore> tiered_store,
                     const TailerStats& tail_stats,
                     PipelineResult& out) {
    out.file_size_bytes = file_size_bytes;
    out.total_lines = total_lines;
    out.error_lines = error_lines;
    out.elapsed_seconds = elapsed_sec;
    out.throughput_gb_per_sec = to_gb_per_sec(file_size_bytes, elapsed_sec);
    out.peak_rss_bytes = get_peak_rss_bytes();
    out.cluster_count = drain.cluster_count();

    auto tops = drain.top_clusters(25);
    out.top_clusters.reserve(tops.size());
    for (const LogCluster* c : tops) {
        out.top_clusters.push_back(*c);
    }
    out.new_error_signatures = drain.new_error_signatures();
    out.anomaly_alerts = anomaly.alerts();
    out.route_baselines = anomaly.baselines();
    out.redaction_stats = red_stats;
    out.inverted_index = std::move(inv_index);
    out.trace_index = std::move(tr_index);
    out.incident_snapshots = std::move(snaps);
    out.webhook_history = std::move(webhooks);
    if (lat_tracker) {
        out.latency_summaries = lat_tracker->summaries();
    }
    out.latency_tracker = std::move(lat_tracker);
    if (rca) {
        for (const auto& alert : out.anomaly_alerts) {
            if (alert.type == AnomalyType::ErrorSpikeZScore) {
                out.root_cause_reports.push_back(rca->attribute_anomaly(alert));
            }
        }
    }
    out.security_alerts = std::move(sec_alerts);
    out.tiered_store = std::move(tiered_store);
    out.tailer_stats = tail_stats;
}

class SequentialEngineRunner {
public:
    explicit SequentialEngineRunner(const PipelineConfig& cfg)
        : config_(cfg),
          drain_(cfg.drain),
          anomaly_(cfg.anomaly),
          redactor_(cfg.redaction),
          blackbox_(cfg.blackbox),
          dispatcher_(cfg.webhook_url, cfg.webhook_live_post),
          rca_(cfg.anomaly.window_seconds),
          sigma_(cfg.sigma) {
        if (cfg.enable_inverted_index) {
            inv_index_ = std::make_shared<InvertedIndex>(cfg.inverted_index);
        }
        if (cfg.enable_trace_index) {
            tr_index_ = std::make_shared<TraceIndex>(cfg.trace_index);
        }
        if (cfg.enable_hdr_histograms) {
            lat_tracker_ = std::make_shared<EndpointLatencyTracker>(cfg.anomaly.window_seconds);
        }
        if (!cfg.tiered_storage_dir.empty()) {
            TieredStorageConfig tcfg = cfg.tiered_storage;
            tcfg.storage_dir = cfg.tiered_storage_dir;
            tiered_store_ = std::make_shared<TieredColumnarStore>(tcfg);
        }
        if (!cfg.sqlite_db_path.empty()) {
            store_ = std::make_unique<SqliteIncidentStore>();
            store_->open(cfg.sqlite_db_path);
        }
    }

    void process_line(std::uint32_t doc_id, std::string_view raw_line) {
        ++lines_;
        bytes_ += raw_line.size() + 1;

        std::string_view safe_line = raw_line;
        if (config_.enable_redaction && redactor_.redact(raw_line, scratch_redacted_, &red_stats_)) {
            safe_line = scratch_redacted_;
        }

        const LogRecord rec = parse_log_record(safe_line);
        if (rec.is_error()) ++errors_;

        const DrainMatchResult dm = drain_.parse(rec, safe_line);
        if (inv_index_) inv_index_->add_document(doc_id, rec, safe_line);
        if (tr_index_ && !rec.trace_id.empty()) tr_index_->observe(doc_id, rec, safe_line);
        if (lat_tracker_ && rec.latency_ms >= 0.0) {
            lat_tracker_->observe(rec.timestamp_sec, rec.service, rec.route, rec.latency_ms);
        }
        if (config_.enable_root_cause) {
            rca_.observe(rec);
        }
        if (config_.enable_sigma_ids) {
            sigma_.observe(rec, safe_line);
        }
        if (tiered_store_) {
            tiered_store_->append(rec, safe_line);
        }

        if (config_.enable_blackbox_snapshots) {
            blackbox_.push(doc_id, rec, safe_line);
            if (dm.triggered_new_error_signature) {
                IncidentSnapshot snap = blackbox_.freeze_snapshot(
                    "NEW_ERROR_SIGNATURE",
                    rec.timestamp_sec,
                    rec.service,
                    rec.route,
                    "Brand-new error signature: " + drain_.new_error_signatures().back().template_str,
                    0.0, 0.0, 1);
                if (store_) store_->save_snapshot(snap);
                dispatcher_.dispatch(snap);
                snapshots_.push_back(std::move(snap));
            }
        }

        anomaly_.observe(rec);
        if (config_.enable_blackbox_snapshots) {
            const auto& alerts = anomaly_.alerts();
            while (prev_alert_count_ < alerts.size()) {
                trigger_incident_from_alert(alerts[prev_alert_count_], blackbox_, store_.get(),
                                            dispatcher_, snapshots_);
                ++prev_alert_count_;
            }
        }
    }

    PipelineResult finalize(std::size_t file_size_bytes, double elapsed_sec, const TailerStats& tail_stats = {}) {
        anomaly_.flush();
        if (config_.enable_blackbox_snapshots) {
            const auto& alerts = anomaly_.alerts();
            while (prev_alert_count_ < alerts.size()) {
                trigger_incident_from_alert(alerts[prev_alert_count_], blackbox_, store_.get(),
                                            dispatcher_, snapshots_);
                ++prev_alert_count_;
            }
        }
        if (inv_index_) inv_index_->optimize();
        if (tiered_store_) tiered_store_->flush();

        PipelineResult res;
        populate_result(file_size_bytes, lines_, errors_, elapsed_sec, drain_, anomaly_,
                        red_stats_, std::move(inv_index_), std::move(tr_index_),
                        std::move(snapshots_), dispatcher_.history(),
                        std::move(lat_tracker_),
                        config_.enable_root_cause ? &rca_ : nullptr,
                        sigma_.alerts(), std::move(tiered_store_), tail_stats, res);
        return res;
    }

private:
    const PipelineConfig& config_;
    DrainParser drain_;
    AnomalyDetector anomaly_;
    PiiRedactor redactor_;
    RedactionStats red_stats_;
    std::shared_ptr<InvertedIndex> inv_index_;
    std::shared_ptr<TraceIndex> tr_index_;
    BlackboxBuffer blackbox_;
    WebhookDispatcher dispatcher_;
    std::unique_ptr<SqliteIncidentStore> store_;
    std::shared_ptr<EndpointLatencyTracker> lat_tracker_;
    RootCauseAnalyzer rca_;
    SigmaLiteEngine sigma_;
    std::shared_ptr<TieredColumnarStore> tiered_store_;
    std::vector<IncidentSnapshot> snapshots_;
    std::string scratch_redacted_;
    std::uint64_t lines_ = 0;
    std::uint64_t errors_ = 0;
    std::size_t bytes_ = 0;
    std::size_t prev_alert_count_ = 0;
};

PipelineResult run_single_thread(const MappedFile& mf, const PipelineConfig& config) {
    const auto t0 = Clock::now();
    SequentialEngineRunner runner(config);
    SimdLineCursor cursor(mf.view());
    std::string_view raw_line;
    std::uint32_t doc_id = 0;

    while (cursor.next(raw_line)) {
        if (raw_line.empty()) continue;
        runner.process_line(doc_id++, raw_line);
    }

    const double sec = std::chrono::duration<double>(Clock::now() - t0).count();
    return runner.finalize(mf.size(), sec);
}

PipelineResult run_spsc(const MappedFile& mf, const PipelineConfig& config) {
    const auto t0 = Clock::now();
    auto ring = std::make_unique<SpscRingBuffer<LineBatch, 256>>();
    SequentialEngineRunner runner(config);
    const char* base = mf.data();

    std::thread producer([&]() {
        SimdLineCursor cursor(mf.view());
        LineBatch batch;
        std::size_t off = 0;
        std::uint32_t len = 0;
        std::uint32_t doc_id = 0;

        while (cursor.next_span(off, len)) {
            if (len == 0) continue;
            batch.spans[batch.count++] = LineSpan{off, len, doc_id++};
            if (batch.count == LineBatch::kMaxSpans) {
                while (!ring->try_push(batch)) {
                    std::this_thread::yield();
                }
                batch.count = 0;
            }
        }
        if (batch.count > 0) {
            while (!ring->try_push(batch)) {
                std::this_thread::yield();
            }
        }
        LineBatch eof;
        eof.is_eof = true;
        while (!ring->try_push(eof)) {
            std::this_thread::yield();
        }
    });

    LineBatch batch;
    for (;;) {
        if (!ring->try_pop(batch)) {
            std::this_thread::yield();
            continue;
        }
        for (std::uint16_t i = 0; i < batch.count; ++i) {
            const LineSpan& sp = batch.spans[i];
            runner.process_line(sp.doc_id, std::string_view(base + sp.offset, sp.length));
        }
        if (batch.is_eof) break;
    }

    producer.join();
    const double sec = std::chrono::duration<double>(Clock::now() - t0).count();
    return runner.finalize(mf.size(), sec);
}

struct WindowBucket {
    std::uint64_t total = 0;
    std::uint64_t errors = 0;
};

struct SecuritySample {
    std::uint32_t doc_id = 0;
    std::int64_t timestamp_sec = 0;
    Severity severity = Severity::Unknown;
    std::uint16_t http_status = 0;
    std::uint64_t bytes_out = 0;
    std::string service;
    std::string route;
    std::string source_ip;
    std::string user_id;
    std::string session_token;
    std::string safe_line;
};

PipelineResult run_mpmc(const MappedFile& mf, const PipelineConfig& config) {
    const auto t0 = Clock::now();
    std::size_t n_workers = config.worker_threads;
    if (n_workers == 0) {
        const unsigned hw = std::thread::hardware_concurrency();
        n_workers = hw > 2 ? static_cast<std::size_t>(hw - 1) : 2;
    }
    n_workers = std::clamp<std::size_t>(n_workers, 1, 16);

    auto ring = std::make_unique<MpmcRingBuffer<LineBatch, 256>>();
    const char* base = mf.data();
    const std::int64_t win_sec = std::max<std::int64_t>(1, config.anomaly.window_seconds);
    PiiRedactor redactor(config.redaction);

    struct WorkerState {
        std::unique_ptr<DrainParser> drain;
        std::unique_ptr<InvertedIndex> inv_index;
        std::unique_ptr<TraceIndex> tr_index;
        std::unique_ptr<BlackboxBuffer> blackbox;
        std::unique_ptr<EndpointLatencyTracker> lat_tracker;
        std::unique_ptr<RootCauseAnalyzer> rca;
        std::vector<SecuritySample> sec_samples;
        RedactionStats red_stats;
        std::uint64_t lines = 0;
        std::uint64_t errors = 0;
        std::map<std::int64_t, std::unordered_map<std::string, WindowBucket>> window_stats;
    };

    std::vector<WorkerState> workers(n_workers);
    for (auto& w : workers) {
        w.drain = std::make_unique<DrainParser>(config.drain);
        if (config.enable_inverted_index) {
            w.inv_index = std::make_unique<InvertedIndex>(config.inverted_index);
        }
        if (config.enable_trace_index) {
            w.tr_index = std::make_unique<TraceIndex>(config.trace_index);
        }
        if (config.enable_blackbox_snapshots) {
            w.blackbox = std::make_unique<BlackboxBuffer>(config.blackbox);
        }
        if (config.enable_hdr_histograms) {
            w.lat_tracker = std::make_unique<EndpointLatencyTracker>(win_sec);
        }
        if (config.enable_root_cause) {
            w.rca = std::make_unique<RootCauseAnalyzer>(win_sec);
        }
    }

    std::vector<std::thread> threads;
    threads.reserve(n_workers);
    for (std::size_t wi = 0; wi < n_workers; ++wi) {
        threads.emplace_back([&, wi]() {
            WorkerState& ws = workers[wi];
            LineBatch batch;
            std::string route_key;
            std::string scratch_redacted;
            for (;;) {
                if (!ring->try_pop(batch)) {
                    std::this_thread::yield();
                    continue;
                }
                if (batch.is_eof) {
                    break;
                }
                for (std::uint16_t i = 0; i < batch.count; ++i) {
                    const LineSpan& sp = batch.spans[i];
                    const std::string_view raw_line(base + sp.offset, sp.length);
                    ++ws.lines;

                    std::string_view safe_line = raw_line;
                    if (config.enable_redaction &&
                        redactor.redact(raw_line, scratch_redacted, &ws.red_stats)) {
                        safe_line = scratch_redacted;
                    }

                    const LogRecord rec = parse_log_record(safe_line);
                    const bool is_err = rec.is_error();
                    if (is_err) ++ws.errors;
                    (void)ws.drain->parse(rec, safe_line);
                    if (ws.inv_index) ws.inv_index->add_document(sp.doc_id, rec, safe_line);
                    if (ws.tr_index && !rec.trace_id.empty()) {
                        ws.tr_index->observe(sp.doc_id, rec, safe_line);
                    }
                    if (ws.blackbox) {
                        ws.blackbox->push(sp.doc_id, rec, safe_line);
                    }
                    if (ws.lat_tracker && rec.latency_ms >= 0.0) {
                        ws.lat_tracker->observe(rec.timestamp_sec, rec.service, rec.route, rec.latency_ms);
                    }
                    if (ws.rca) {
                        ws.rca->observe(rec);
                    }
                    if (config.enable_sigma_ids &&
                        (!rec.source_ip.empty() || !rec.session_token.empty()) &&
                        (rec.http_status == 401 || rec.http_status == 403 || rec.http_status == 404 ||
                         rec.bytes_out > 0 || is_err)) {
                        SecuritySample ss;
                        ss.doc_id = sp.doc_id;
                        ss.timestamp_sec = rec.timestamp_sec;
                        ss.severity = rec.severity;
                        ss.http_status = rec.http_status;
                        ss.bytes_out = rec.bytes_out;
                        ss.service = std::string(rec.service);
                        ss.route = std::string(rec.route);
                        ss.source_ip = std::string(rec.source_ip);
                        ss.user_id = std::string(rec.user_id);
                        ss.session_token = std::string(rec.session_token);
                        ss.safe_line = std::string(safe_line);
                        ws.sec_samples.push_back(std::move(ss));
                    }

                    const std::int64_t w_start =
                        (rec.timestamp_sec >= 0) ? (rec.timestamp_sec - (rec.timestamp_sec % win_sec)) : 0;
                    route_key.clear();
                    route_key.append(rec.service);
                    route_key.push_back('|');
                    route_key.append(rec.route);
                    auto& wb = ws.window_stats[w_start][route_key];
                    ++wb.total;
                    if (is_err) ++wb.errors;
                }
            }
        });
    }

    // Producer: SIMD mmap line scanner pushing batches
    SimdLineCursor cursor(mf.view());
    LineBatch batch;
    std::size_t off = 0;
    std::uint32_t len = 0;
    std::uint32_t doc_id = 0;
    while (cursor.next_span(off, len)) {
        if (len == 0) continue;
        batch.spans[batch.count++] = LineSpan{off, len, doc_id++};
        if (batch.count == LineBatch::kMaxSpans) {
            while (!ring->try_push(batch)) {
                std::this_thread::yield();
            }
            batch.count = 0;
        }
    }
    if (batch.count > 0) {
        while (!ring->try_push(batch)) {
            std::this_thread::yield();
        }
    }
    for (std::size_t wi = 0; wi < n_workers; ++wi) {
        LineBatch eof;
        eof.is_eof = true;
        while (!ring->try_push(eof)) {
            std::this_thread::yield();
        }
    }

    for (auto& t : threads) {
        t.join();
    }

    // Merge worker outputs
    DrainParser merged_drain(config.drain);
    RedactionStats merged_red;
    std::shared_ptr<InvertedIndex> merged_inv =
        config.enable_inverted_index ? std::make_shared<InvertedIndex>(config.inverted_index) : nullptr;
    std::shared_ptr<TraceIndex> merged_tr =
        config.enable_trace_index ? std::make_shared<TraceIndex>(config.trace_index) : nullptr;
    std::shared_ptr<EndpointLatencyTracker> merged_lat =
        config.enable_hdr_histograms ? std::make_shared<EndpointLatencyTracker>(win_sec) : nullptr;
    RootCauseAnalyzer merged_rca(win_sec);
    BlackboxBuffer merged_bb(config.blackbox);

    std::uint64_t total_lines = 0;
    std::uint64_t error_lines = 0;
    std::map<std::int64_t, std::unordered_map<std::string, WindowBucket>> merged_windows;
    std::vector<BlackboxEntry> tail_entries;
    std::vector<SecuritySample> all_sec_samples;

    for (auto& ws : workers) {
        total_lines += ws.lines;
        error_lines += ws.errors;
        merged_red.lines_scanned += ws.red_stats.lines_scanned;
        merged_red.lines_modified += ws.red_stats.lines_modified;
        merged_red.api_keys_masked += ws.red_stats.api_keys_masked;
        merged_red.jwt_bearer_masked += ws.red_stats.jwt_bearer_masked;
        merged_red.credit_cards_masked += ws.red_stats.credit_cards_masked;
        merged_red.emails_hashed += ws.red_stats.emails_hashed;
        merged_red.ips_hashed += ws.red_stats.ips_hashed;
        merged_red.kv_secrets_masked += ws.red_stats.kv_secrets_masked;

        merged_drain.merge_from(*ws.drain);
        if (merged_inv && ws.inv_index) merged_inv->merge_from(*ws.inv_index);
        if (merged_tr && ws.tr_index) merged_tr->merge_from(*ws.tr_index);
        if (merged_lat && ws.lat_tracker) merged_lat->merge_from(*ws.lat_tracker);
        if (config.enable_root_cause && ws.rca) merged_rca.merge_from(*ws.rca);
        if (ws.blackbox) {
            for (const auto& e : ws.blackbox->entries()) {
                tail_entries.push_back(e);
            }
        }
        for (auto& ss : ws.sec_samples) {
            all_sec_samples.push_back(std::move(ss));
        }
        for (const auto& [w_start, rmap] : ws.window_stats) {
            auto& dst_rmap = merged_windows[w_start];
            for (const auto& [rkey, wb] : rmap) {
                auto& dst = dst_rmap[rkey];
                dst.total += wb.total;
                dst.errors += wb.errors;
            }
        }
    }

    if (!tail_entries.empty()) {
        std::sort(tail_entries.begin(), tail_entries.end(),
                  [](const BlackboxEntry& a, const BlackboxEntry& b) {
                      return a.doc_id < b.doc_id;
                  });
        for (const auto& e : tail_entries) {
            LogRecord r;
            r.timestamp_sec = e.timestamp_sec;
            r.severity = e.severity;
            r.service = e.service;
            r.route = e.route;
            r.trace_id = e.trace_id;
            merged_bb.push(e.doc_id, r, e.redacted_line);
        }
    }

    SigmaLiteEngine sigma(config.sigma);
    if (!all_sec_samples.empty()) {
        std::sort(all_sec_samples.begin(), all_sec_samples.end(),
                  [](const SecuritySample& a, const SecuritySample& b) {
                      return a.doc_id < b.doc_id;
                  });
        for (const auto& ss : all_sec_samples) {
            LogRecord r;
            r.timestamp_sec = ss.timestamp_sec;
            r.severity = ss.severity;
            r.http_status = ss.http_status;
            r.bytes_out = ss.bytes_out;
            r.service = ss.service;
            r.route = ss.route;
            r.source_ip = ss.source_ip;
            r.user_id = ss.user_id;
            r.session_token = ss.session_token;
            sigma.observe(r, ss.safe_line);
        }
    }

    // Optional Tiered Columnar Storage pass over redacted mmap stream
    std::shared_ptr<TieredColumnarStore> tiered_store;
    if (!config.tiered_storage_dir.empty()) {
        TieredStorageConfig tcfg = config.tiered_storage;
        tcfg.storage_dir = config.tiered_storage_dir;
        tiered_store = std::make_shared<TieredColumnarStore>(tcfg);
        SimdLineCursor tcursor(mf.view());
        std::string_view rline;
        std::string scratch_red;
        while (tcursor.next(rline)) {
            if (rline.empty()) continue;
            std::string_view safe = rline;
            if (config.enable_redaction && redactor.redact(rline, scratch_red)) {
                safe = scratch_red;
            }
            tiered_store->append(parse_log_record(safe), safe);
        }
        tiered_store->flush();
    }

    AnomalyDetector anomaly(config.anomaly);
    for (const auto& [w_start, rmap] : merged_windows) {
        for (const auto& [rkey, wb] : rmap) {
            const std::size_t sep = rkey.find('|');
            const std::string_view svc(rkey.data(), sep);
            const std::string_view rte(rkey.data() + sep + 1, rkey.size() - sep - 1);
            anomaly.observe_batch(w_start, svc, rte, wb.total, wb.errors);
        }
    }
    anomaly.flush();

    std::vector<IncidentSnapshot> snapshots;
    WebhookDispatcher dispatcher(config.webhook_url, config.webhook_live_post);
    std::unique_ptr<SqliteIncidentStore> store;
    if (!config.sqlite_db_path.empty()) {
        store = std::make_unique<SqliteIncidentStore>();
        store->open(config.sqlite_db_path);
    }

    if (config.enable_blackbox_snapshots) {
        for (const auto& sig : merged_drain.new_error_signatures()) {
            IncidentSnapshot snap = merged_bb.freeze_snapshot(
                "NEW_ERROR_SIGNATURE",
                sig.timestamp_sec,
                sig.service,
                sig.route,
                "Brand-new error signature: " + sig.template_str,
                0.0, 0.0, 1);
            if (store) store->save_snapshot(snap);
            dispatcher.dispatch(snap);
            snapshots.push_back(std::move(snap));
        }
        for (const auto& alert : anomaly.alerts()) {
            trigger_incident_from_alert(alert, merged_bb, store.get(), dispatcher, snapshots);
        }
    }

    const double sec = std::chrono::duration<double>(Clock::now() - t0).count();
    PipelineResult res;
    populate_result(mf.size(), total_lines, error_lines, sec, merged_drain, anomaly, merged_red,
                    std::move(merged_inv), std::move(merged_tr),
                    std::move(snapshots), dispatcher.history(),
                    std::move(merged_lat),
                    config.enable_root_cause ? &merged_rca : nullptr,
                    sigma.alerts(), std::move(tiered_store), {}, res);
    return res;
}

}  // namespace

PipelineResult run_pipeline(const std::string& file_path, const PipelineConfig& config) {
    MappedFile mf;
    mf.open(file_path);

    switch (config.mode) {
        case PipelineMode::SingleThread:
            return run_single_thread(mf, config);
        case PipelineMode::Spsc:
            return run_spsc(mf, config);
        case PipelineMode::Mpmc:
            return run_mpmc(mf, config);
    }
    return run_spsc(mf, config);
}

PipelineResult run_live_tail(const std::string& file_path,
                             const PipelineConfig& config,
                             const BackpressureConfig& bp_config,
                             const std::atomic<bool>& stop_flag,
                             std::size_t max_idle_polls) {
    const auto t0 = Clock::now();
    SequentialEngineRunner runner(config);
    LiveTailer tailer(file_path, bp_config);
    std::uint32_t doc_id = 0;

    tailer.run(
        [&](std::string_view line) {
            runner.process_line(doc_id++, line);
        },
        stop_flag,
        max_idle_polls);

    const double sec = std::chrono::duration<double>(Clock::now() - t0).count();
    return runner.finalize(tailer.stats().bytes_total, sec, tailer.stats());
}

BenchmarkComparison run_benchmark_comparison(const std::string& file_path,
                                             const PipelineConfig& config) {
    BenchmarkComparison cmp;
    MappedFile mf;
    mf.open(file_path);
    cmp.file_size_bytes = mf.size();

    {
        const auto t0 = Clock::now();
        volatile std::size_t nl = count_newlines_simd(mf.data(), mf.size());
        cmp.mmap_simd_scan_sec = std::chrono::duration<double>(Clock::now() - t0).count();
        cmp.mmap_simd_scan_gb_s = to_gb_per_sec(mf.size(), cmp.mmap_simd_scan_sec);
        cmp.total_lines = static_cast<std::uint64_t>(nl);
    }

    {
        PipelineConfig spsc_cfg = config;
        spsc_cfg.mode = PipelineMode::Spsc;
        const PipelineResult r = run_spsc(mf, spsc_cfg);
        cmp.spsc_pipeline_sec = r.elapsed_seconds;
        cmp.spsc_pipeline_gb_s = r.throughput_gb_per_sec;
        cmp.spsc_peak_rss_bytes = r.peak_rss_bytes;
        cmp.total_lines = r.total_lines;
    }

    {
        PipelineConfig mpmc_cfg = config;
        mpmc_cfg.mode = PipelineMode::Mpmc;
        const PipelineResult r = run_mpmc(mf, mpmc_cfg);
        cmp.mpmc_pipeline_sec = r.elapsed_seconds;
        cmp.mpmc_pipeline_gb_s = r.throughput_gb_per_sec;
        cmp.mpmc_peak_rss_bytes = r.peak_rss_bytes;
    }

    mf.close();

    {
        const auto t0 = Clock::now();
        std::ifstream ifs(file_path, std::ios::in);
        DrainParser drain(config.drain);
        AnomalyDetector anomaly(config.anomaly);
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.empty()) continue;
            if (line.back() == '\r') line.pop_back();
            const LogRecord rec = parse_log_record(line);
            (void)drain.parse(rec, line);
            anomaly.observe(rec);
        }
        anomaly.flush();
        cmp.ifstream_getline_sec = std::chrono::duration<double>(Clock::now() - t0).count();
        cmp.ifstream_getline_gb_s = to_gb_per_sec(cmp.file_size_bytes, cmp.ifstream_getline_sec);
        cmp.ifstream_peak_rss_bytes = get_peak_rss_bytes();
    }

    return cmp;
}

void generate_synthetic_log_file(const std::string& output_path,
                                 std::size_t target_size_mb,
                                 std::uint64_t seed) {
    std::FILE* fp = std::fopen(output_path.c_str(), "wb");
    if (!fp) {
        throw std::runtime_error("Failed to open output path: " + output_path);
    }

    std::vector<char> io_buf(1024 * 1024);
    std::setvbuf(fp, io_buf.data(), _IOFBF, io_buf.size());

    std::mt19937_64 rng(seed);
    const std::size_t target_bytes = target_size_mb * 1024ULL * 1024ULL;
    std::size_t written = 0;

    constexpr int kTotalMinutes = 40;
    const std::size_t bytes_per_minute = std::max<std::size_t>(1024, target_bytes / kTotalMinutes);

    char line_buf[700];
    const char* pods[] = {"pod-7a", "pod-2c", "pod-9f", "pod-4b", "pod-1e"};
    const char* regions[] = {"ap-south", "us-east-1", "eu-west-1"};

    for (int minute = 0; minute < kTotalMinutes && written < target_bytes; ++minute) {
        std::size_t min_written = 0;
        const int hh = minute / 60;
        const int mm = minute % 60;

        if (minute == 24) {
            const int dlen = std::snprintf(
                line_buf, sizeof(line_buf),
                "2026-12-08T%02d:%02d:55Z INFO service=checkout route=/deploy status=200 "
                "DEPLOY version=v2.4.1 node=node-04 rollout=canary\n",
                hh, mm);
            if (dlen > 0) {
                std::fwrite(line_buf, 1, static_cast<std::size_t>(dlen), fp);
                written += static_cast<std::size_t>(dlen);
            }
        }

        const bool is_checkout_outage = (minute >= 25 && minute <= 28);
        const bool is_search_dead_man = (minute >= 30 && minute <= 34);

        if (minute == 15) {
            // Inject a Sigma-Lite Credential Stuffing burst (25 failed logins across 10 users from 1 IP)
            for (int a = 0; a < 25; ++a) {
                const int slen = std::snprintf(
                    line_buf, sizeof(line_buf),
                    "2026-12-08T%02d:%02d:%02dZ WARN service=auth route=/api/v1/login status=401 "
                    "source_ip=203.0.113.77 user_id=victim%02d region=ap-south latency_ms=18 "
                    "Authentication failed for account\n",
                    hh, mm, a % 60, a % 10);
                if (slen > 0) {
                    std::fwrite(line_buf, 1, static_cast<std::size_t>(slen), fp);
                    written += static_cast<std::size_t>(slen);
                }
            }
        }

        int sec = 0;
        std::uint64_t idx = 0;
        while (min_written < bytes_per_minute && written < target_bytes) {
            sec = static_cast<int>((idx * 7) % 60);
            const std::uint32_t user_id = 1000 + static_cast<std::uint32_t>(rng() % 9000);
            const char* pod = pods[rng() % 5];
            const char* region = regions[idx % 3];
            const std::uint32_t ip_last = 10 + static_cast<std::uint32_t>(rng() % 230);
            const std::uint32_t lat = 8 + static_cast<std::uint32_t>(rng() % 140);
            const std::uint32_t trace_num = static_cast<std::uint32_t>(minute * 100000 + idx);

            int len = 0;
            const std::uint64_t pick = idx % 10;

            if (pick < 4) {
                if (is_checkout_outage && (idx % 4 != 0)) {
                    if (minute == 26 && (idx % 50 == 0)) {
                        len = std::snprintf(
                            line_buf, sizeof(line_buf),
                            "2026-12-08T%02d:%02d:%02d.%03dZ FATAL service=checkout route=/api/v1/checkout status=503 "
                            "region=%s version=v2.4.1 host=node-04 trace_id=tr-%08x latency_ms=%u "
                            "err_code=LEDGER_DEADLOCK Deadlock detected in payment ledger shard %u on %s key=sk-live-9988776655aabbcc\n",
                            hh, mm, sec, static_cast<int>((idx * 17) % 900),
                            region, trace_num, lat + 950,
                            static_cast<unsigned>(user_id % 16), pod);
                    } else {
                        len = std::snprintf(
                            line_buf, sizeof(line_buf),
                            "2026-12-08T%02d:%02d:%02d.%03dZ ERROR service=checkout route=/api/v1/checkout status=503 "
                            "region=%s version=v2.4.1 host=node-04 trace_id=tr-%08x latency_ms=%u "
                            "err_code=DB_TIMEOUT User %u failed checkout on %s after %ums\n",
                            hh, mm, sec, static_cast<int>((idx * 17) % 900),
                            region, trace_num, lat + 450,
                            user_id, pod, lat + 450);
                    }
                } else {
                    len = std::snprintf(
                        line_buf, sizeof(line_buf),
                        "2026-12-08T%02d:%02d:%02d.%03dZ INFO service=checkout route=/api/v1/checkout status=200 "
                        "region=%s version=v2.4.0 host=%s trace_id=tr-%08x latency_ms=%u "
                        "User %u completed checkout on %s in %ums\n",
                        hh, mm, sec, static_cast<int>((idx * 17) % 900),
                        region, pod, trace_num, lat,
                        user_id, pod, lat);
                }
            } else if (pick < 7) {
                if (idx % 97 == 0) {
                    len = std::snprintf(
                        line_buf, sizeof(line_buf),
                        "2026-12-08T%02d:%02d:%02d.%03dZ ERROR service=auth route=/api/v1/login status=500 "
                        "region=%s trace_id=tr-%08x latency_ms=%u "
                        "Token validation timeout from 10.24.1.%u on %s\n",
                        hh, mm, sec, static_cast<int>((idx * 13) % 900),
                        region, trace_num, lat + 300,
                        ip_last, pod);
                } else {
                    len = std::snprintf(
                        line_buf, sizeof(line_buf),
                        "2026-12-08T%02d:%02d:%02d.%03dZ INFO service=auth route=/api/v1/login status=200 "
                        "region=%s trace_id=tr-%08x latency_ms=%u "
                        "Authenticated user %u from 10.24.1.%u in %ums\n",
                        hh, mm, sec, static_cast<int>((idx * 13) % 900),
                        region, trace_num, lat,
                        user_id, ip_last, lat);
                }
            } else {
                if (is_search_dead_man) {
                    len = std::snprintf(
                        line_buf, sizeof(line_buf),
                        "2026-12-08T%02d:%02d:%02d.%03dZ INFO service=inventory route=/api/v1/stock status=200 "
                        "region=%s trace_id=tr-%08x latency_ms=%u "
                        "Cache hit for sku-%u in %s (%ums)\n",
                        hh, mm, sec, static_cast<int>((idx * 11) % 900),
                        region, trace_num, lat,
                        user_id, region, lat);
                } else {
                    len = std::snprintf(
                        line_buf, sizeof(line_buf),
                        "2026-12-08T%02d:%02d:%02d.%03dZ INFO service=search route=/api/v1/search status=200 "
                        "region=%s trace_id=tr-%08x latency_ms=%u "
                        "Query req-%08x served from %s in %ums\n",
                        hh, mm, sec, static_cast<int>((idx * 11) % 900),
                        region, trace_num, lat,
                        static_cast<unsigned>(rng()), region, lat);
                }
            }

            if (len > 0) {
                std::fwrite(line_buf, 1, static_cast<std::size_t>(len), fp);
                written += static_cast<std::size_t>(len);
                min_written += static_cast<std::size_t>(len);
            }
            ++idx;
        }
    }

    std::fclose(fp);
}

}  // namespace log_engine
