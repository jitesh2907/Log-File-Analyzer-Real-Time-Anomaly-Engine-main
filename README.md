# Log File Analyzer & Real-Time Anomaly Engine

High-throughput C++20 log analysis, compliance redaction, distributed tracing, and real-time anomaly detection engine built around seven core subsystems:

1. **Automatic Log Pattern Clustering (Drain Algorithm)** — Online fixed-depth parse tree ([`include/log_engine/drain.hpp`](include/log_engine/drain.hpp), [`src/drain.cpp`](src/drain.cpp)) that masks dynamic tokens (numbers, unit-suffixed metrics, IPv4, UUIDs, ISO timestamps, hex hashes, and dynamic IDs such as `pod-7a` / `req-0a1b`) without regex overhead, collapsing raw log streams into canonical templates (`User <*> failed checkout on <*>`) and immediately surfacing **Brand-New Error Signatures** on first occurrence.
2. **Zero-Copy Memory-Mapped Ingestion (`mmap`) + Lock-Free Ring Buffers + SIMD Scanning** — Cross-platform memory-mapped file abstraction ([`include/log_engine/mapped_file.hpp`](include/log_engine/mapped_file.hpp), [`src/mapped_file.cpp`](src/mapped_file.cpp)) using POSIX `mmap()` (`MADV_SEQUENTIAL`) or Windows `CreateFileMappingA` / `MapViewOfFile` (`FILE_FLAG_SEQUENTIAL_SCAN`), paired with AVX2/SSE2 SIMD newline scanning ([`include/log_engine/simd_scanner.hpp`](include/log_engine/simd_scanner.hpp)) and cache-line-aligned lock-free **SPSC** and **MPMC** ring buffers ([`include/log_engine/ring_buffer.hpp`](include/log_engine/ring_buffer.hpp)) passing zero-copy `(offset, length, doc_id)` spans into `std::string_view` slices.
3. **Adaptive EWMA / Z-Score & Dead-Man Silent Drop Detection** — Per-`(service, route)` Exponentially Weighted Moving Average (EWMA) mean and variance tracker ([`include/log_engine/anomaly_detector.hpp`](include/log_engine/anomaly_detector.hpp), [`src/anomaly_detector.cpp`](src/anomaly_detector.cpp)) that triggers `ERROR_SPIKE_ZSCORE` when observed errors deviate by $> 3\sigma$ (with Winsorized baseline protection) and triggers `DEAD_MAN_SILENT_DROP` when traffic on an active route drops to `0` (or below `silent_drop_ratio` with $Z < -3\sigma$).
4. **In-Flight PII & Secret Redaction Pipeline** — Deterministic Aho-Corasick multi-pattern automaton + DFA/Luhn scanner ([`include/log_engine/pii_redactor.hpp`](include/log_engine/pii_redactor.hpp), [`src/pii_redactor.cpp`](src/pii_redactor.cpp)) masking `sk-live-***`, `Bearer ***`, `eyJ***[REDACTED:JWT]`, `password=***`, Luhn-validated credit cards (`[REDACTED:CC]`), and pseudonymized `email:<hash>` / `ip:<hash>` in-flight before Drain templates, inverted index postings, or SQLite incident snapshots are written.
5. **Distributed Trace & Session Reconstruction (`trace_id` Correlation)** — Secondary hash index ([`include/log_engine/trace_index.hpp`](include/log_engine/trace_index.hpp), [`src/trace_index.cpp`](src/trace_index.cpp)) extracting `trace_id` / `request_id` / `correlation_id` and `latency_ms` across microservices, reconstructing chronological cross-service timelines and highlighting the exact failing/high-latency bottleneck step.
6. **Compressed Roaring Bitmaps & Memory-Budgeted Inverted Indexing** — Self-contained C++20 Roaring Bitmap engine ([`include/log_engine/roaring_bitmap.hpp`](include/log_engine/roaring_bitmap.hpp), [`src/roaring_bitmap.cpp`](src/roaring_bitmap.cpp)) with `ArrayContainer`, `BitsetContainer`, and RLE `RunContainer` compression backing a memory-budgeted multi-keyword boolean index ([`include/log_engine/inverted_index.hpp`](include/log_engine/inverted_index.hpp), [`src/inverted_index.cpp`](src/inverted_index.cpp)) for microsecond queries such as `level:ERROR AND service:checkout AND region:ap-south`.
7. **Tail-Based Incident Blackbox Snapshots, SQLite Persistence, Webhooks & Web UI** — Continuous trailing 60-second circular RAM buffer ([`include/log_engine/blackbox_buffer.hpp`](include/log_engine/blackbox_buffer.hpp), [`src/blackbox_buffer.cpp`](src/blackbox_buffer.cpp)) that freezes pre-crash `DEBUG`/`INFO`/`WARN`/`ERROR` context on anomaly triggers into SQLite and Slack/Discord-compatible JSON webhooks ([`include/log_engine/incident_store.hpp`](include/log_engine/incident_store.hpp), [`src/incident_store.cpp`](src/incident_store.cpp)), served via an embedded interactive Web UI ([`include/log_engine/web_ui.hpp`](include/log_engine/web_ui.hpp), [`src/web_ui.cpp`](src/web_ui.cpp)).

---

## Build & Run Tests

Requires CMake 3.20+, SQLite3 development headers/libraries, and a C++20 compiler (`g++`, `clang++`, or MSVC).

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
# 1. Generate a synthetic microservice outage log (with 5xx spikes, leaked secrets, traces, and Dead-Man drop)
./build/log_analyzer generate outage.log --size-mb 64

# 2. Analyze with MPMC RingBuffer, PII redaction, Roaring Index query, and SQLite incident persistence
./build/log_analyzer analyze outage.log --mode mpmc --sqlite incidents.db --query "level:ERROR AND service:checkout AND region:ap-south"

# 3. Reconstruct a distributed trace timeline
./build/log_analyzer analyze outage.log --trace tr-003b8b80

# 4. Launch embedded Web UI for interactive Roaring queries, Incident Snapshots, and 1-click trace drilldown
./build/log_analyzer serve outage.log --mode mpmc --sqlite incidents.db --port 8080

# 5. Run built-in C++ throughput & Peak RSS comparison
./build/log_analyzer bench outage.log --no-redact --no-index --no-trace
```

---

## Measured Benchmarks

- **256 MB (2,198,178 lines) Core Ingestion Benchmark** (Windows, GCC 15.2.0 `-O3 -mavx2 -msse4.2`, Python 3.12.11 via [`benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py)):
  - `mmap` + AVX2 SIMD scan only: **0.180 s (1.386 GB/s)**
  - `mmap` + AVX2 SIMD + **MPMC RingBuffer** (Drain + EWMA/Z-Score): **0.132 s (1.890 GB/s)**
  - `mmap` + AVX2 SIMD + **SPSC RingBuffer** (Drain + EWMA/Z-Score): **1.618 s (0.154 GB/s)**
  - `std::ifstream` + `std::getline` (Drain + EWMA/Z-Score): **2.230 s (0.112 GB/s)**
  - Python buffered I/O + `re`: **40.273 s (0.006 GB/s)**
- **16 MB (94,281 lines) Full Enterprise Pipeline** (PII Redaction + Drain + EWMA/Z-Score + Roaring Index + Trace Index + SQLite Blackbox Snapshots):
  - Roaring Index footprint: **50 terms, 179.464 KB RAM**
  - Boolean query `level:ERROR AND service:checkout AND region:ap-south`: **154 matches in 68.2 µs**
