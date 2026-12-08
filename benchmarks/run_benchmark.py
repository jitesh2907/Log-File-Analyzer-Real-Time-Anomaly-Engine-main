#!/usr/bin/env python3
"""
Benchmark comparing Zero-Copy mmap + SIMD + Lock-Free RingBuffer C++ engine
against std::ifstream and Python regex/line scanning on multi-hundred-MB / GB logs.
"""

import argparse
import os
import re
import subprocess
import sys
import tempfile
import time

try:
    import tracemalloc
except ImportError:
    tracemalloc = None


LOG_PATTERN = re.compile(
    r"^(?P<ts>\S+)\s+(?P<sev>\w+)\s+service=(?P<svc>\S+)\s+route=(?P<route>\S+)\s+status=(?P<status>\d+)\s+(?P<msg>.*)$"
)
VAR_TOKEN = re.compile(r"\b(?:\d+(?:\.\d+)?(?:ms|s|%)?|(?:\d{1,3}\.){3}\d{1,3}|pod-[a-z0-9]+|req-[0-9a-f]+|sku-\d+)\b")


def python_baseline(file_path: str):
    file_bytes = os.path.getsize(file_path)
    if tracemalloc:
        tracemalloc.start()

    t0 = time.perf_counter()
    lines = 0
    errors = 0
    templates = set()

    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            lines += 1
            m = LOG_PATTERN.match(line)
            if m:
                if m.group("sev") in ("ERROR", "FATAL") or int(m.group("status")) >= 500:
                    errors += 1
                msg = VAR_TOKEN.sub("<*>", m.group("msg"))
                templates.add(msg)

    elapsed = time.perf_counter() - t0
    peak_py_mb = 0.0
    if tracemalloc:
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_py_mb = peak_bytes / (1024 * 1024)

    gb = file_bytes / (1024 ** 3)
    gb_s = gb / elapsed if elapsed > 0 else 0.0
    return {
        "lines": lines,
        "errors": errors,
        "templates": len(templates),
        "elapsed": elapsed,
        "gb_s": gb_s,
        "peak_mb": peak_py_mb,
    }


def main():
    parser = argparse.ArgumentParser(description="Benchmark C++ LogEngine vs Python baseline")
    parser.add_argument("--exe", default="build/log_analyzer.exe", help="Path to log_analyzer binary")
    parser.add_argument("--size-mb", type=int, default=256, help="Synthetic log size in MB")
    parser.add_argument("--keep", action="store_true", help="Keep generated log file")
    args = parser.parse_args()

    if not os.path.exists(args.exe):
        alt = "build/log_analyzer"
        if os.path.exists(alt):
            args.exe = alt
        else:
            print(f"Error: executable not found at {args.exe}", file=sys.stderr)
            sys.exit(1)

    tmp_dir = tempfile.gettempdir()
    log_path = os.path.join(tmp_dir, f"log_engine_bench_{args.size_mb}mb.log")

    print(f"[1/3] Generating {args.size_mb} MB synthetic outage log at {log_path} ...")
    subprocess.run([args.exe, "generate", log_path, "--size-mb", str(args.size_mb)], check=True)

    print("\n[2/3] Running C++ Zero-Copy mmap + SIMD + RingBuffer vs std::ifstream benchmark ...")
    subprocess.run([args.exe, "bench", log_path], check=True)

    print("\n[3/3] Running Python regex/buffered reader baseline ...")
    py_res = python_baseline(log_path)
    print(
        f"5. Python buffered + regex: {py_res['elapsed']:.3f} s "
        f"({py_res['gb_s']:.3f} GB/s, lines={py_res['lines']}, "
        f"traced_peak={py_res['peak_mb']:.2f} MB)"
    )

    if not args.keep and os.path.exists(log_path):
        os.remove(log_path)


if __name__ == "__main__":
    main()
