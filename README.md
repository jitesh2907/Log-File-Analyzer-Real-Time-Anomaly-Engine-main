# Log File Analyzer & Real-Time Anomaly Engine

High-throughput C++20 observability, compliance, latency, and security analytics engine featuring twelve core systems:

1. **Automatic Log Pattern Clustering (Drain Algorithm)** — Online fixed-depth parse tree ([`drain.hpp`](include/log_engine/drain.hpp), [`drain.cpp`](src/drain.cpp)) masking dynamic tokens (IPs, UUIDs, timestamps, numbers, hex hashes, pod IDs) without regex overhead and surfacing **Brand-New Error Signatures** on first occurrence.
2. **Zero-Copy Memory-Mapped Ingestion (`mmap`) + Lock-Free Ring Buffers + AVX2 SIMD** — Cross-platform memory-mapped reader ([`mapped_file.hpp`](include/log_engine/mapped_file.hpp), [`simd_scanner.hpp`](include/log_engine/simd_scanner.hpp), [`ring_buffer.hpp`](include/log_engine/ring_buffer.hpp)) with lock-free **SPSC** and **MPMC** ring buffers passing zero-copy `(offset, length, doc_id)` spans.
3. **Adaptive EWMA / Z-Score & Dead-Man Silent Drop Detection** — Per-`(service, route)` EWMA mean/variance baselines ([`anomaly_detector.hpp`](include/log_engine/anomaly_detector.hpp)) triggering `ERROR_SPIKE_ZSCORE` ($>3\sigma$) and `DEAD_MAN_SILENT_DROP`.
4. **In-Flight PII & Secret Redaction Pipeline** — Deterministic Aho-Corasick + DFA/Luhn scanner ([`pii_redactor.hpp`](include/log_engine/pii_redactor.hpp)) masking API keys (`sk-live-***`), `Bearer ***`, JWTs, key-value secrets, Luhn-valid credit cards, and pseudonymized `email:<hash>` / `ip:<hash>` before storage or indexing.
5. **Distributed Trace & Session Reconstruction (`trace_id` Correlation)** — Secondary hash index ([`trace_index.hpp`](include/log_engine/trace_index.hpp)) reconstructing chronological cross-service timelines and highlighting failing/slow bottleneck hops.
6. **Compressed Roaring Bitmaps & Memory-Budgeted Inverted Index** — Pure C++20 Roaring Bitmaps (`ArrayContainer`, `BitsetContainer`, RLE `RunContainer`) ([`roaring_bitmap.hpp`](include/log_engine/roaring_bitmap.hpp), [`inverted_index.hpp`](include/log_engine/inverted_index.hpp)) supporting microsecond boolean queries (`level:ERROR AND service:checkout AND region:ap-south`).
7. **Tail-Based Incident Blackbox Snapshots, SQLite Persistence, Webhooks & Web UI** — Rolling 60s RAM circular buffer ([`blackbox_buffer.hpp`](include/log_engine/blackbox_buffer.hpp), [`incident_store.hpp`](include/log_engine/incident_store.hpp), [`web_ui.hpp`](include/log_engine/web_ui.hpp)) persisting pre-crash context to SQLite and dispatching Slack/Discord JSON webhooks.
8. **Live `tail -f` File-Rotation & Backpressure Engine** — Kernel FS notifications (`inotify` / `kqueue` / Windows directory notifications + inode/FileIndex tracking) ([`live_tailer.hpp`](include/log_engine/live_tailer.hpp)) that drain remaining bytes from rotated inodes before switching files, paired with adaptive sampling and backpressure watermarks.
9. **Automated Root-Cause Attribution (Change-Point & Deployment Correlation)** — Tracks `DEPLOY` / `FEATURE_FLAG_*` markers and computes Mutual Information & Lift across `(host, version, region, endpoint, user_agent, service)` ([`root_cause.hpp`](include/log_engine/root_cause.hpp)).
10. **Log-Derived HDR Latency Histograms** — Bounded-memory High Dynamic Range Histograms per endpoint and time slice ([`hdr_histogram.hpp`](include/log_engine/hdr_histogram.hpp)) computing `p50`, `p95`, `p99`, `p99.9` with zero sorting overhead.
11. **Behavioral Security & Intrusion Detection (Sigma-Lite Engine)** — Stateful sliding-window entity tracking ([`sigma_ids.hpp`](include/log_engine/sigma_ids.hpp)) detecting **Credential Stuffing**, **Scanner / Recon**, and **Data Exfiltration Spikes**.
12. **Tiered Storage & Columnar Block Compression (Zstandard)** — Time-partitioned immutable `.zcol` segments ([`tiered_storage.hpp`](include/log_engine/tiered_storage.hpp)) with delta+ZigZag+varint timestamps, dictionary-encoded services/routes, Zstd-compressed columns, and a sparse min/max timestamp index.
13. **Pipe-Based Query Language (SPL / LogQL-Lite)** — Recursive-descent filter & pipe compiler ([`pipe_query.hpp`](include/log_engine/pipe_query.hpp)) supporting `extract`, `where`, `top N`, `count by`, and HDR `p50`/`p95`/`p99`/`p99.9`/`avg` aggregations over Roaring Bitmap intersections in both CLI (`--pipe`) and Web UI (`/api/pipe`).
14. **Deterministic Chaos & Log-Replay Benchmark Suite** — High-rate synthetic multi-service replayer ([`chaos_replay.hpp`](include/log_engine/chaos_replay.hpp)) verifying 0 warmup false positives and millisecond detection latency across `memory_leak`, `db_timeout`, `brute_force`, and `silent_drop` chaos scenarios.

---

## Build & Run Tests

Requires CMake 3.20+, SQLite3, Zstandard (`libzstd`), and a C++20 compiler.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
./build/log_engine_tests
```

On Windows with MinGW:

```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
.\build\log_engine_tests.exe
```

---

## CLI Usage

```bash
# Generate synthetic outage + security + deploy dataset
./build/log_analyzer generate outage.log --size-mb 32

# Full analysis with MPMC RingBuffer, SQLite incident snapshots, Zstd tiered segments, and Pipe/Roaring query
./build/log_analyzer analyze outage.log --mode mpmc --sqlite incidents.db --tiered-dir ./cold_segments --pipe 'service:checkout level:ERROR | extract "err_code=(?P<code>\w+)" | top 5 code'

# Run Deterministic Chaos & Log-Replay Suite (verifies 0 false positives + ms detection latency)
./build/log_analyzer chaos --scenario all --rate 250000

# Live rotation-aware tailing with adaptive backpressure
./build/log_analyzer tail /var/log/app.log --sqlite incidents.db

# Embedded Web UI for interactive queries, Root-Cause Attribution, HDR latency, and 1-click trace drilldown
./build/log_analyzer serve outage.log --mode mpmc --sqlite incidents.db --port 8080
```
