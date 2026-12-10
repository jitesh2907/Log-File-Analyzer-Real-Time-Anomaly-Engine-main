# Log File Analyzer & Real-Time Anomaly Engine

[![Live Demo on Vercel](https://img.shields.io/badge/Live%20Demo-Vercel-000000?style=for-the-badge&logo=vercel)](https://logfileanalyzerrealtimeanomalyengin.vercel.app)

> **Live Web UI:** **[https://logfileanalyzerrealtimeanomalyengin.vercel.app](https://logfileanalyzerrealtimeanomalyengin.vercel.app)**

A high-throughput **C++20 observability, security, and anomaly-detection engine** paired with an **interactive Vercel Web UI & Serverless API** for exploring logs, running SPL-style pipe queries, reconstructing distributed traces, and inspecting incident snapshots directly in your browser.

---

## Why This Project Exists

During production outages, engineers drown in millions of noisy log lines (`User 4921 failed checkout on pod-7a` vs `User 8832 failed checkout on pod-2c`), static alert thresholds (`errors > 50/min`) cause alert fatigue at peak traffic while missing subtle 3 AM bugs, and sensitive tokens (`sk-live-...`, JWTs, credit cards) accidentally leak into log indexes.

This engine solves those problems in a single, zero-bloat stack:

| Capability | What It Does |
| --- | --- |
| **Zero-Copy `mmap` + AVX2 SIMD + Lock-Free Ring Buffers** | Reads multi-GB files straight from the OS page cache using `mmap()`/`MapViewOfFile`, AVX2 newline scanning, and cache-line-aligned **SPSC / MPMC** ring buffers at up to **1.89 GB/s**. |
| **Drain Log Pattern Clustering** | Online fixed-depth parse tree masks dynamic tokens (IDs, IPs, UUIDs, timestamps, numbers) into canonical templates (`User <*> failed checkout on <*>`) and flags **Brand-New Error Signatures** on first occurrence. |
| **Adaptive EWMA / Z-Score & Dead-Man Alerts** | Tracks per-`(service, route)` EWMA mean & variance, alerting only on $> 3\sigma$ spikes or **Silent Traffic Drops** (traffic suddenly dropping to `0`). |
| **Automated Root-Cause Attribution** | Correlates `DEPLOY` / `FEATURE_FLAG_*` markers and ranks `(version, host, region, endpoint)` by Mutual Information & Lift (e.g., `99.1% of errors on version=v2.4.1, host=node-04`). |
| **HDR Latency Histograms** | Bounded-memory per-endpoint High Dynamic Range histograms delivering instant `p50`, `p95`, `p99`, and `p99.9` tail latencies with zero sorting overhead. |
| **In-Flight PII & Secret Redaction** | Deterministic Aho-Corasick + DFA/Luhn scanner masks `sk-live-***`, `Bearer ***`, JWTs, passwords, Luhn-valid credit cards, and pseudonymizes emails/IPs **before** indexing or storage. |
| **Sigma-Lite Behavioral Security IDS** | Sliding-window entity tracking detects **Credential Stuffing**, **Scanner / Recon (`403`/`404` on `/.env`, `/admin`)**, and **Data Exfiltration Spikes**. |
| **Distributed Trace Reconstruction** | Indexes `trace_id` / `request_id` across microservices to reconstruct chronological timelines and highlight the exact failing/slow hop. |
| **Compressed Roaring Bitmaps & Pipe Query Language** | Memory-budgeted inverted index supporting boolean + SPL/LogQL-Lite pipe queries (<code>service:checkout level:ERROR &#124; extract "err_code=(?P&lt;code&gt;\w+)" &#124; top 5 code</code>). |
| **Tail-Based Incident Snapshots + SQLite + Webhooks** | Keeps the trailing 60s of `DEBUG`/`INFO`/`WARN`/`ERROR` logs in a RAM circular buffer and flushes frozen redacted context to SQLite & Slack/Discord JSON webhooks when anomalies fire. |
| **Tiered Zstd Columnar Storage** | Compresses cold 15-minute segments column-by-column (`delta+varint` timestamps, dictionary-encoded services/routes, Zstd message blobs) with a sparse min/max timestamp index. |
| **Live `tail -f` Rotation & Backpressure** | Tracks file inodes (`inotify`/`kqueue`/Windows FS events), drains remaining bytes from rotated files before switching, and applies adaptive sampling above RAM watermarks. |
| **Deterministic Chaos & Replay Suite** | Replays multi-service traffic at **200k–360k+ lines/sec** and injects memory leaks, DB timeouts, brute-force bursts, and silent drops to verify `0` false positives and sub-millisecond detection. |

---

## Architecture Overview

```
Raw Logs / Rotating Files (mmap + AVX2 SIMD / LiveTailer)
        │
        ▼
Lock-Free SPSC / MPMC Ring Buffers  ──► Backpressure & Adaptive Sampling
        │
        ▼
In-Flight PII & Secret Redactor (Aho-Corasick + Luhn DFA)
        │
        ├──► Drain Online Parse Tree ──► Brand-New Error Signatures
        ├──► EWMA / Z-Score + Dead-Man Detector + Root-Cause Attribution
        ├──► HDR Latency Histograms (p50 / p95 / p99 / p99.9)
        ├──► Sigma-Lite Security IDS (Stuffing / Recon / Exfil)
        ├──► Roaring Bitmap Inverted Index + Pipe Query Engine
        ├──► Distributed Trace Index (trace_id Timeline)
        └──► 60s Tail Blackbox Buffer ──► SQLite + Slack/Discord Webhooks
                                       └──► Zstd Columnar Cold Segments (.zcol)
```

---

## Live Demo & Deploy on Vercel

**Live Deployment:** [https://logfileanalyzerrealtimeanomalyengin.vercel.app](https://logfileanalyzerrealtimeanomalyengin.vercel.app)

This repository includes a ready-to-deploy **Vercel Serverless Web UI** ([`vercel.json`](vercel.json), [`public/index.html`](public/index.html), [`api/index.py`](api/index.py)) using **zero external Python dependencies**.

> **Note:** Vercel's serverless platform hosts the interactive dashboard and Python serverless API (`public/index.html` + `api/index.py`) so anyone can paste logs, run SPL pipe queries, inspect Drain templates, reconstruct traces, and view alerts directly in the browser. For multi-GB `mmap` + AVX2 + `libzstd` + `inotify` workloads, run the native C++20 binary (`log_analyzer`) locally or in a container.

### Option 1: Deploy via Vercel Dashboard (Recommended)
1. Push this repository to GitHub.
2. Go to [vercel.com/new](https://vercel.com/new) and import the repository.
3. Keep the default **Framework Preset: Other** (Vercel automatically reads `vercel.json`).
4. Click **Deploy** — your live dashboard runs at [https://logfileanalyzerrealtimeanomalyengin.vercel.app](https://logfileanalyzerrealtimeanomalyengin.vercel.app).

### Option 2: Deploy via Vercel CLI
```bash
npm i -g vercel
vercel --prod
```

### Preview the Vercel App Locally
```bash
python api/index.py
# Open http://127.0.0.1:8000
```

---

## Build & Run the Native C++20 Engine

### Prerequisites
- **CMake** 3.20+
- **C++20 Compiler** (`g++` 12+, `clang++`, or MSVC)
- **SQLite3** & **Zstandard (`libzstd`)** development libraries

### Build & Run All 16 Test Suites

**Linux / macOS:**
```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
./build/log_engine_tests
```

**Windows (MinGW UCRT64):**
```powershell
cmake -S . -B build -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 8
.\build\log_engine_tests.exe
```

---

## CLI Quickstart (Native C++20)

```bash
# 1. Generate a synthetic outage + security + deploy log file
./build/log_analyzer generate outage.log --size-mb 64

# 2. Run full MPMC analysis with SQLite snapshots, Zstd cold segments, and a Pipe query
./build/log_analyzer analyze outage.log --mode mpmc \
  --sqlite incidents.db \
  --tiered-dir ./cold_segments \
  --pipe 'service:checkout level:ERROR | extract "err_code=(?P<code>\w+)" | top 5 code'

# 3. Query endpoint p99 latency by region using SPL / LogQL-Lite pipe syntax
./build/log_analyzer analyze outage.log --mode mpmc \
  --pipe 'endpoint:/api/v1/checkout | p99(latency_ms) by region'

# 4. Reconstruct a cross-service distributed trace timeline
./build/log_analyzer analyze outage.log --trace tr-003b8b80

# 5. Run the Deterministic Chaos & Log-Replay Suite (0 false positives check)
./build/log_analyzer chaos --scenario all --lines-per-window 5000

# 6. Tail a live rotating log file with adaptive backpressure
./build/log_analyzer tail /var/log/app.log --sqlite incidents.db

# 7. Launch the embedded C++ Web UI on localhost
./build/log_analyzer serve outage.log --mode mpmc --sqlite incidents.db --port 8080
```

---

## Measured Benchmarks

### 256 MB (2,198,178 Lines) Core Ingestion Benchmark
Measured on Windows (GCC 15.2.0 `-O3 -mavx2 -msse4.2`, Python 3.12.11 via [`benchmarks/run_benchmark.py`](benchmarks/run_benchmark.py)):

| Method | Elapsed | Throughput |
| --- | ---: | ---: |
| `mmap` + AVX2 SIMD + **MPMC RingBuffer** (Drain + EWMA/Z-Score) | **0.132 s** | **1.890 GB/s** |
| `mmap` + AVX2 SIMD raw newline scan | 0.180 s | 1.386 GB/s |
| `mmap` + AVX2 SIMD + **SPSC RingBuffer** (Drain + EWMA/Z-Score) | 1.618 s | 0.154 GB/s |
| `std::ifstream` + `std::getline` | 2.230 s | 0.112 GB/s |
| Python buffered I/O + regex baseline | 40.273 s | 0.006 GB/s |

### Deterministic Chaos Suite & Columnar Storage
- **Chaos Replay (`log_analyzer chaos --scenario all`)**: `362,547 lines/sec`, `0` warmup false positives; detected `cascading_db_timeout` in `0.03 ms`, `brute_force_ip_burst` in `0.05 ms`, `silent_traffic_drop` in `0.09 ms`, and `memory_leak_slowdown` in `16.50 ms`.
- **Tiered Zstd Columnar Storage**: **9.17x–26.90x** compression ratio across 15-minute `.zcol` segments with sparse min/max block skipping.
- **Roaring Bitmap Index**: `53` terms in `196 KB` RAM; pipe aggregation over `17,735` matched rows completes in milliseconds.

---

## Repository Structure

```
├── api/index.py                 # Vercel Python serverless API (zero external deps)
├── public/index.html            # Vercel interactive observability dashboard
├── vercel.json                  # Vercel routing & serverless function config
├── include/log_engine/          # C++20 public headers (Drain, mmap, SIMD, RingBuffers,
│                                #   EWMA, PII, Roaring, Trace, Blackbox, HDR, RCA, Sigma,
│                                #   Zstd Tiered Storage, LiveTailer, PipeQuery, Chaos)
├── src/                         # C++20 implementations & CLI (main.cpp)
├── tests/test_main.cpp          # 16 deterministic unit & integration test suites
├── benchmarks/run_benchmark.py  # Throughput & RSS benchmark vs std::ifstream & Python
└── CMakeLists.txt               # CMake 3.20+ build configuration
```
