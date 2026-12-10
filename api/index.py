"""
Vercel Serverless API for the Log File Analyzer & Real-Time Anomaly Engine Web UI.

Uses Python standard library only (zero external pip dependencies) so it deploys
cleanly on Vercel (@vercel/python) and can also be tested locally via:
    python api/index.py
"""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import hashlib
import json
import math
import os
import re
import time
from urllib.parse import parse_qs, urlparse


# ---------------------------------------------------------------------------
# PII & Secret Redactor (Aho-Corasick-style deterministic token/Luhn masking)
# ---------------------------------------------------------------------------
RE_API_KEY = re.compile(r"\b(sk-live-|sk_live_|sk-test-|sk_test_|pk_live_|AKIA|ASIA|ghp_|gho_|xoxb-|xoxp-|AIza)[A-Za-z0-9_-]{8,}\b")
RE_BEARER = re.compile(r"\b([Bb]earer\s+)[A-Za-z0-9._~+/=-]{6,}")
RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")
RE_KV_SECRET = re.compile(r"\b(password|passwd|secret|api_key|apikey|token)=([^\s&,;]+)")
RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
RE_CC = re.compile(r"(?<![A-Za-z0-9.])(\d(?:[\d -]{11,22}\d))(?![A-Za-z0-9.])")


def luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return (total % 10) == 0


def short_hash(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]


def redact_line(line: str, stats: dict) -> str:
    modified = False

    def _sub_api(m):
        nonlocal modified
        modified = True
        stats["api_keys_masked"] += 1
        return f"{m.group(1)}***"

    def _sub_bearer(m):
        nonlocal modified
        modified = True
        stats["jwt_bearer_masked"] += 1
        return f"{m.group(1)}***"

    def _sub_jwt(_m):
        nonlocal modified
        modified = True
        stats["jwt_bearer_masked"] += 1
        return "eyJ***[REDACTED:JWT]"

    def _sub_kv(m):
        nonlocal modified
        modified = True
        stats["kv_secrets_masked"] += 1
        return f"{m.group(1)}=***"

    def _sub_cc(m):
        nonlocal modified
        raw_digits = re.sub(r"[ -]", "", m.group(1))
        if luhn_valid(raw_digits):
            modified = True
            stats["credit_cards_masked"] += 1
            return "[REDACTED:CC]"
        return m.group(0)

    def _sub_email(m):
        nonlocal modified
        modified = True
        stats["emails_hashed"] += 1
        return f"email:{short_hash(m.group(0))}"

    def _sub_ip(m):
        nonlocal modified
        modified = True
        stats["ips_hashed"] += 1
        return f"ip:{short_hash(m.group(0))}"

    out = RE_API_KEY.sub(_sub_api, line)
    out = RE_BEARER.sub(_sub_bearer, out)
    out = RE_JWT.sub(_sub_jwt, out)
    out = RE_KV_SECRET.sub(_sub_kv, out)
    out = RE_CC.sub(_sub_cc, out)
    out = RE_EMAIL.sub(_sub_email, out)
    out = RE_IPV4.sub(_sub_ip, out)
    if modified:
        stats["lines_modified"] += 1
    return out


# ---------------------------------------------------------------------------
# Log Record Parser & Drain Clustering
# ---------------------------------------------------------------------------
RE_ISO = re.compile(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)")
RE_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RE_NUM_UNIT = re.compile(r"^[+-]?\d+(?:\.\d+)?(?:ms|us|ns|s|%|B|KB|MB|GB)?$")
RE_ALNUM_ID = re.compile(r"^(?!.*/)[A-Za-z]+[-_][A-Za-z0-9]*\d[A-Za-z0-9_-]*$")
RE_HEX = re.compile(r"^(?:0x[0-9a-fA-F]+|[0-9a-fA-F]{8,})$")


def parse_ts(tok: str):
    if RE_ISO.match(tok):
        clean = tok.rstrip("Z").replace(" ", "T")
        try:
            dt = datetime.fromisoformat(clean).replace(tzinfo=timezone.utc)
            return int(dt.timestamp()), int(dt.timestamp() * 1000)
        except ValueError:
            pass
    if tok.isdigit() and 9 <= len(tok) <= 13:
        val = int(tok)
        if len(tok) == 13:
            return val // 1000, val
        return val, val * 1000
    return 0, 0


def parse_log_record(line: str) -> dict:
    parts = line.strip().split()
    rec = {
        "ts": 0,
        "ts_ms": 0,
        "level": "INFO",
        "service": "default",
        "route": "/",
        "status": 0,
        "region": "",
        "host": "",
        "version": "",
        "trace_id": "",
        "source_ip": "",
        "user_id": "",
        "latency_ms": None,
        "deploy_marker": "",
        "message": line,
    }
    if not parts:
        return rec

    idx = 0
    ts, ts_ms = parse_ts(parts[0])
    if ts > 0:
        rec["ts"] = ts
        rec["ts_ms"] = ts_ms
        idx = 1

    levels = {"TRACE", "DEBUG", "INFO", "WARN", "WARNING", "ERROR", "FATAL", "CRITICAL"}
    msg_start = idx
    while idx < len(parts):
        tok = parts[idx]
        up = tok.strip("[]").upper()
        if up in levels and idx <= 2:
            rec["level"] = "WARN" if up == "WARNING" else ("FATAL" if up == "CRITICAL" else up)
            idx += 1
            msg_start = idx
            continue
        if "=" in tok:
            k, v = tok.split("=", 1)
            kl = k.lower()
            if kl in ("service", "svc"):
                rec["service"] = v
            elif kl in ("route", "path", "uri", "endpoint"):
                rec["route"] = v
            elif kl in ("status", "code") and v.isdigit():
                rec["status"] = int(v)
            elif kl in ("region", "az"):
                rec["region"] = v
            elif kl in ("host", "node"):
                rec["host"] = v
            elif kl in ("version", "ver"):
                rec["version"] = v
            elif kl in ("trace_id", "request_id", "correlation_id"):
                rec["trace_id"] = v
            elif kl in ("source_ip", "client_ip", "src_ip"):
                rec["source_ip"] = v
            elif kl in ("user_id", "user", "username"):
                rec["user_id"] = v
            elif kl in ("latency_ms", "duration_ms", "latency", "duration", "dur"):
                num = v[:-2] if v.endswith("ms") else (v[:-1] if v.endswith("s") else v)
                try:
                    val = float(num)
                    if v.endswith("s") and not v.endswith("ms"):
                        val *= 1000.0
                    rec["latency_ms"] = val
                except ValueError:
                    pass
            elif kl in ("level", "lvl"):
                rec["level"] = v.upper()
            idx += 1
            msg_start = idx
            continue
        if tok in ("DEPLOY", "FEATURE_FLAG_ON", "FEATURE_FLAG_OFF", "CONFIG_CHANGE"):
            rec["deploy_marker"] = " ".join(parts[idx:])
            break
        break

    rec["message"] = " ".join(parts[msg_start:]) if msg_start < len(parts) else line
    return rec


def is_var_token(tok: str) -> bool:
    core = tok.rstrip(",;.")
    if not core or core == "<*>":
        return True
    if RE_NUM_UNIT.match(core) or RE_UUID.match(core) or RE_HEX.match(core):
        return True
    if RE_ALNUM_ID.match(core):
        return True
    if core.startswith("ip:") or core.startswith("email:"):
        return True
    return False


def percentile(sorted_vals: list, p: float) -> float:
    if not sorted_vals:
        return 0.0
    k = math.ceil((p / 100.0) * len(sorted_vals)) - 1
    k = max(0, min(k, len(sorted_vals) - 1))
    return sorted_vals[k]


# ---------------------------------------------------------------------------
# Sample Realistic Outage + Security + Trace Dataset
# ---------------------------------------------------------------------------
def build_default_sample_logs() -> str:
    lines = []
    base = 1765161600  # 2025-12-08T02:40:00Z approx -> format cleanly via ISO
    for m in range(10):
        mm = 10 + m
        # Normal baseline across checkout, auth, search
        for i in range(12):
            ss = (i * 5) % 60
            reg = ["ap-south", "us-east-1", "eu-west-1"][i % 3]
            lines.append(
                f"2026-12-08T08:{mm:02d}:{ss:02d}.120Z INFO service=checkout route=/api/v1/checkout "
                f"status=200 region={reg} version=v2.4.0 host=pod-{(i%3)+1} trace_id=tr-ok-{m}-{i} "
                f"latency_ms={18 + (i % 15)} User {4100 + i} completed checkout on pod-{i%4}a in {18 + (i%15)}ms"
            )
            lines.append(
                f"2026-12-08T08:{mm:02d}:{ss:02d}.220Z INFO service=auth route=/api/v1/login "
                f"status=200 region={reg} trace_id=tr-auth-{m}-{i} latency_ms={11 + (i % 7)} "
                f"Authenticated user {2000 + i} from 10.24.1.{10 + i}"
            )
            if m < 8:
                lines.append(
                    f"2026-12-08T08:{mm:02d}:{ss:02d}.310Z INFO service=search route=/api/v1/search "
                    f"status=200 region={reg} trace_id=tr-srch-{m}-{i} latency_ms={22 + (i % 12)} "
                    f"Query req-{100000 + m*100 + i:08x} served from {reg}"
                )

        # Credential stuffing burst at minute 14
        if m == 4:
            for a in range(22):
                lines.append(
                    f"2026-12-08T08:{mm:02d}:{a:02d}.050Z WARN service=auth route=/api/v1/login "
                    f"status=401 source_ip=203.0.113.77 user_id=victim{a%8:02d} region=ap-south "
                    f"latency_ms=9 Authentication failed for account"
                )

        # Canary deploy at end of minute 16
        if m == 6:
            lines.append(
                f"2026-12-08T08:{mm:02d}:58.000Z INFO service=checkout route=/deploy status=200 "
                f"DEPLOY version=v2.4.1 node=node-04 rollout=canary"
            )

        # Checkout outage in minutes 17..18 + PII leak + distributed trace failure + search Dead-Man drop in 18..19
        if m in (7, 8):
            for i in range(18):
                ss = (i * 3) % 60
                reg = ["ap-south", "us-east-1", "eu-west-1"][i % 3]
                if i == 0 and m == 7:
                    # Multi-hop distributed trace failure across 4 services!
                    lines.append(f"2026-12-08T08:{mm:02d}:01.010Z INFO service=api-gateway route=/api/v1/checkout status=200 region=ap-south trace_id=tr-outage-42 latency_ms=4.2 Incoming checkout request")
                    lines.append(f"2026-12-08T08:{mm:02d}:01.025Z INFO service=auth-service route=/verify status=200 region=ap-south trace_id=tr-outage-42 latency_ms=7.8 Verified Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyNDIifQ.sig12345678")
                    lines.append(f"2026-12-08T08:{mm:02d}:01.490Z ERROR service=checkout route=/api/v1/checkout status=503 region=ap-south version=v2.4.1 host=node-04 trace_id=tr-outage-42 latency_ms=465.0 err_code=DB_TIMEOUT User 4921 failed checkout on pod-7a")
                    lines.append(f"2026-12-08T08:{mm:02d}:01.510Z FATAL service=db-proxy route=/sql/ledger status=504 region=ap-south version=v2.4.1 host=node-04 trace_id=tr-outage-42 latency_ms=480.0 err_code=LEDGER_DEADLOCK Deadlock in shard 3 key=sk-live-9988776655aabbcc email=ops@example.com card=4532-0151-1283-0366")
                else:
                    lines.append(
                        f"2026-12-08T08:{mm:02d}:{ss:02d}.400Z ERROR service=checkout route=/api/v1/checkout "
                        f"status=503 region={reg} version=v2.4.1 host=node-04 trace_id=tr-err-{m}-{i} "
                        f"latency_ms={440 + i * 8} err_code=DB_TIMEOUT User {8800 + i} failed checkout on pod-2c"
                    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Full Analysis Engine (In-Memory Serverless Pipeline)
# ---------------------------------------------------------------------------
def analyze_logs(raw_text: str) -> dict:
    t0 = time.perf_counter()
    raw_lines = [ln for ln in raw_text.splitlines() if ln.strip()]

    red_stats = {
        "lines_scanned": len(raw_lines),
        "lines_modified": 0,
        "api_keys_masked": 0,
        "jwt_bearer_masked": 0,
        "credit_cards_masked": 0,
        "emails_hashed": 0,
        "ips_hashed": 0,
        "kv_secrets_masked": 0,
    }

    docs = []
    clusters = {}
    cluster_list = []
    new_sigs = []
    traces = defaultdict(list)
    latencies = defaultdict(list)
    windows = defaultdict(lambda: defaultdict(lambda: {"total": 0, "errors": 0}))
    win_attrs = defaultdict(lambda: {"total": 0, "errors": 0, "attrs": defaultdict(lambda: [0, 0])})
    deploys = []
    ip_auth_failures = defaultdict(list)
    sec_alerts = []
    seen_sec_keys = set()
    postings = defaultdict(set)

    for doc_id, raw in enumerate(raw_lines):
        safe = redact_line(raw, red_stats)
        rec = parse_log_record(safe)
        is_err = rec["level"] in ("ERROR", "FATAL") or rec["status"] >= 500
        docs.append({"doc_id": doc_id, "line": safe, "rec": rec, "is_err": is_err})

        # Inverted index postings
        postings[f"level:{rec['level']}".lower()].add(doc_id)
        postings[f"service:{rec['service']}".lower()].add(doc_id)
        postings[f"route:{rec['route']}"] .add(doc_id)
        if rec["status"]:
            postings[f"status:{rec['status']}"].add(doc_id)
        if rec["region"]:
            postings[f"region:{rec['region']}".lower()].add(doc_id)
        for tok in safe.split():
            t = tok.strip(",;.)(")
            if "=" not in t and ":" not in t and len(t) >= 2 and not is_var_token(t):
                postings[t.lower()].add(doc_id)

        # Drain template clustering
        toks = ["<*>" if is_var_token(t) else t for t in rec["message"].split()]
        tmpl = " ".join(toks)
        if tmpl not in clusters:
            cid = len(cluster_list) + 1
            cobj = {
                "id": cid,
                "template": tmpl,
                "count": 1,
                "is_error": is_err,
                "first_ts": rec["ts"],
                "service": rec["service"],
                "route": rec["route"],
            }
            clusters[tmpl] = cobj
            cluster_list.append(cobj)
            if is_err:
                new_sigs.append(
                    {
                        "cluster_id": cid,
                        "timestamp_sec": rec["ts"],
                        "service": rec["service"],
                        "route": rec["route"],
                        "template": tmpl,
                    }
                )
        else:
            clusters[tmpl]["count"] += 1
            if is_err:
                clusters[tmpl]["is_error"] = True

        # Trace correlation
        if rec["trace_id"]:
            traces[rec["trace_id"]].append(
                {
                    "doc_id": doc_id,
                    "timestamp_ms": rec["ts_ms"],
                    "latency_ms": rec["latency_ms"] if rec["latency_ms"] is not None else -1.0,
                    "http_status": rec["status"],
                    "service": rec["service"],
                    "route": rec["route"],
                    "redacted_line": safe,
                    "is_err": is_err,
                }
            )

        # Latency HDR stats
        if rec["latency_ms"] is not None:
            latencies[(rec["service"], rec["route"])].append(rec["latency_ms"])

        # Window stats for EWMA/Z-Score & RCA
        win = (rec["ts"] - (rec["ts"] % 60)) if rec["ts"] > 0 else 0
        windows[win][(rec["service"], rec["route"])]["total"] += 1
        if is_err:
            windows[win][(rec["service"], rec["route"])]["errors"] += 1

        if rec["deploy_marker"]:
            deploys.append({"ts": rec["ts"], "service": rec["service"], "marker": rec["deploy_marker"]})

        wa = win_attrs[win]
        wa["total"] += 1
        if is_err:
            wa["errors"] += 1
        for dim, val in (
            ("version", rec["version"]),
            ("host", rec["host"]),
            ("region", rec["region"]),
            ("endpoint", rec["route"]),
            ("service", rec["service"]),
        ):
            if val:
                k = f"{dim}={val}"
                wa["attrs"][k][0] += 1
                if is_err:
                    wa["attrs"][k][1] += 1

        # Sigma-Lite Credential Stuffing check
        if rec["source_ip"] and (rec["status"] in (401, 403) or "authentication failed" in safe.lower()):
            arr = ip_auth_failures[rec["source_ip"]]
            arr.append((rec["ts"], rec["user_id"]))
            arr[:] = [x for x in arr if rec["ts"] - x[0] <= 60]
            distinct = {x[1] for x in arr if x[1]}
            if len(arr) > 20 and len(distinct) > 5 and rec["source_ip"] not in seen_sec_keys:
                seen_sec_keys.add(rec["source_ip"])
                sec_alerts.append(
                    {
                        "rule": "CREDENTIAL_STUFFING",
                        "entity": rec["source_ip"],
                        "summary": f"{len(arr)} failed logins across {len(distinct)} distinct users from {rec['source_ip']} in 60s",
                    }
                )

    # EWMA / Z-Score & Dead-Man Silent Drop evaluation
    all_routes = set()
    for wmap in windows.values():
        all_routes.update(wmap.keys())

    route_ewma = {}
    anomalies = []
    rca_reports = []
    sorted_wins = sorted(windows.keys())

    for w_idx, w in enumerate(sorted_wins):
        for rkey in all_routes:
            obs = windows[w].get(rkey, {"total": 0, "errors": 0})
            st = route_ewma.setdefault(
                rkey, {"n": 0, "m_err": 0.0, "v_err": 0.0, "m_tot": 0.0, "v_tot": 0.0}
            )
            if st["n"] >= 4:
                sd_err = max(math.sqrt(st["v_err"]), 0.5)
                z_err = (obs["errors"] - st["m_err"]) / sd_err
                if z_err > 3.0 and obs["errors"] >= 2:
                    anomalies.append(
                        {
                            "type": "ERROR_SPIKE_ZSCORE",
                            "window_start_ts": w,
                            "service": rkey[0],
                            "route": rkey[1],
                            "observed_total": obs["total"],
                            "observed_errors": obs["errors"],
                            "baseline_mean": round(st["m_err"], 2),
                            "z_score": round(z_err, 2),
                        }
                    )
                    # Root-cause attribution
                    wa = win_attrs[w]
                    if wa["errors"] > 0:
                        best_attr = max(
                            wa["attrs"].items(),
                            key=lambda kv: kv[1][1] / max(1, wa["errors"]),
                            default=None,
                        )
                        dep = next((d["marker"] for d in reversed(deploys) if d["ts"] <= w + 60), "")
                        if best_attr:
                            share = (best_attr[1][1] / wa["errors"]) * 100.0
                            summary = f"{share:.1f}% of anomalous errors share {best_attr[0]}"
                            if dep:
                                summary += f"; preceded by {dep}"
                            rca_reports.append(
                                {
                                    "service": rkey[0],
                                    "human_summary": summary,
                                    "correlated_deploy": dep,
                                }
                            )
                if st["m_tot"] >= 5.0 and obs["total"] == 0:
                    sd_tot = max(math.sqrt(st["v_tot"]), 1.0)
                    z_tot = (0.0 - st["m_tot"]) / sd_tot
                    anomalies.append(
                        {
                            "type": "DEAD_MAN_SILENT_DROP",
                            "window_start_ts": w,
                            "service": rkey[0],
                            "route": rkey[1],
                            "observed_total": 0,
                            "observed_errors": 0,
                            "baseline_mean": round(st["m_tot"], 2),
                            "z_score": round(z_tot, 2),
                        }
                    )

            # EWMA update
            alpha = 0.25
            if st["n"] == 0:
                st["m_err"], st["m_tot"] = float(obs["errors"]), float(obs["total"])
            else:
                d_e = obs["errors"] - st["m_err"]
                st["m_err"] += alpha * d_e
                st["v_err"] = (1.0 - alpha) * (st["v_err"] + alpha * d_e * d_e)
                if obs["total"] > 0:
                    d_t = obs["total"] - st["m_tot"]
                    st["m_tot"] += alpha * d_t
                    st["v_tot"] = (1.0 - alpha) * (st["v_tot"] + alpha * d_t * d_t)
            st["n"] += 1

    # Tail-based blackbox incident snapshots (last 12 lines prior to anomaly)
    snapshots = []
    for idx, a in enumerate(anomalies[:6]):
        matching = [d for d in docs if d["rec"]["ts"] <= a["window_start_ts"] + 60][-12:]
        tr_id = next((d["rec"]["trace_id"] for d in reversed(matching) if d["rec"]["trace_id"]), "")
        snapshots.append(
            {
                "snapshot_id": idx + 1,
                "trigger_type": a["type"],
                "service": a["service"],
                "route": a["route"],
                "trace_id": tr_id,
                "z_score": a["z_score"],
                "summary": f"{a['type']} obs={a['observed_errors']}/{a['observed_total']} baseline={a['baseline_mean']} z={a['z_score']}",
                "context_lines": [{"doc_id": d["doc_id"], "redacted_line": d["line"]} for d in matching],
            }
        )

    lat_summaries = []
    for (svc, rte), vals in latencies.items():
        sv = sorted(vals)
        lat_summaries.append(
            {
                "service": svc,
                "route": rte,
                "count": len(sv),
                "p50_ms": round(percentile(sv, 50), 2),
                "p95_ms": round(percentile(sv, 95), 2),
                "p99_ms": round(percentile(sv, 99), 2),
                "p999_ms": round(percentile(sv, 99.9), 2),
                "max_ms": round(sv[-1], 2),
            }
        )
    lat_summaries.sort(key=lambda x: x["p99_ms"], reverse=True)

    cluster_list.sort(key=lambda c: c["count"], reverse=True)
    err_traces = sorted([tid for tid, evts in traces.items() if any(e["is_err"] for e in evts)])[:20]

    elapsed = time.perf_counter() - t0
    return {
        "docs": docs,
        "postings": postings,
        "traces": traces,
        "summary": {
            "total_lines": len(docs),
            "error_lines": sum(1 for d in docs if d["is_err"]),
            "elapsed_ms": round(elapsed * 1000.0, 2),
            "cluster_count": len(cluster_list),
            "index_terms": len(postings),
            "redaction": red_stats,
            "top_clusters": cluster_list[:20],
            "new_error_signatures": new_sigs,
            "anomaly_alerts": anomalies,
            "root_cause_reports": rca_reports,
            "latency_summaries": lat_summaries,
            "security_alerts": sec_alerts,
            "incident_snapshots": snapshots,
            "error_trace_ids": err_traces,
        },
    }


STATE = analyze_logs(build_default_sample_logs())


# ---------------------------------------------------------------------------
# Filter + Pipe Query Executor
# ---------------------------------------------------------------------------
def eval_filter_str(expr: str, postings: dict, total_docs: int) -> set:
    toks = re.findall(r"\(|\)|[^\s()]+", expr)
    if not toks:
        return set(range(total_docs))
    pos = 0

    def norm_term(t: str) -> str:
        if t.startswith("endpoint:"):
            t = "route:" + t[9:]
        if ":" in t:
            k, v = t.split(":", 1)
            return f"{k.lower()}:{v if k.lower() == 'route' else v.lower()}"
        return t.lower()

    def parse_or():
        lhs = parse_and()
        while pos < len(toks) and toks[pos].upper() in ("OR", "||"):
            advance()
            lhs = lhs | parse_and()
        return lhs

    def parse_and():
        lhs = parse_prim()
        while pos < len(toks) and toks[pos].upper() not in ("OR", "||") and toks[pos] != ")":
            if toks[pos].upper() in ("AND", "&&"):
                advance()
            lhs = lhs & parse_prim()
        return lhs

    def advance():
        nonlocal pos
        pos += 1

    def parse_prim():
        nonlocal pos
        if pos >= len(toks):
            return set()
        if toks[pos] == "(":
            pos += 1
            inner = parse_or()
            if pos < len(toks) and toks[pos] == ")":
                pos += 1
            return inner
        t = toks[pos]
        pos += 1
        return set(postings.get(norm_term(t), set()))

    return parse_or()


def run_pipe_query(query_str: str, state: dict) -> dict:
    t0 = time.perf_counter()
    # Split by '|' outside quotes
    parts = re.split(r"""\|(?=(?:[^"'\\]|\\.|"(?:\\.|[^"])*"|'(?:\\.|[^'])*')*$)""", query_str)
    matched_ids = sorted(eval_filter_str(parts[0].strip(), state["postings"], len(state["docs"])))
    stages = [p.strip() for p in parts[1:] if p.strip()]

    extract_re = None
    where_clause = None
    terminal = None

    for st in stages:
        if st.startswith("extract "):
            pat = st[8:].strip().strip('"').strip("'")
            extract_re = re.compile(pat)
        elif st.startswith("where "):
            m = re.match(r"where\s+(\S+)\s+(==|=|!=|>=|<=|>|<|contains)\s+(.+)", st)
            if m:
                where_clause = (m.group(1), m.group(2), m.group(3).strip().strip('"').strip("'"))
        else:
            terminal = st

    rows_scanned = 0
    counts = Counter()
    hist_groups = defaultdict(list)
    sample_lines = []

    def get_field(fname: str, doc: dict, extracted: dict) -> str:
        if fname in extracted:
            return extracted[fname]
        rec = doc["rec"]
        if fname == "endpoint":
            return rec["route"]
        if fname in rec and rec[fname] is not None:
            return str(rec[fname])
        m = re.search(rf"\b{re.escape(fname)}=(\S+)", doc["line"])
        return m.group(1) if m else ""

    for did in matched_ids:
        doc = state["docs"][did]
        rows_scanned += 1
        ext = {}
        if extract_re:
            m = extract_re.search(doc["line"])
            if m:
                ext.update(m.groupdict())
        if where_clause:
            f, op, rhs = where_clause
            lhs = get_field(f, doc, ext)
            if not lhs:
                continue
            if op == "contains":
                if rhs not in lhs:
                    continue
            else:
                try:
                    d1, d2 = float(lhs), float(rhs)
                    ok = (
                        (op in ("=", "==") and d1 == d2)
                        or (op == "!=" and d1 != d2)
                        or (op == ">" and d1 > d2)
                        or (op == ">=" and d1 >= d2)
                        or (op == "<" and d1 < d2)
                        or (op == "<=" and d1 <= d2)
                    )
                except ValueError:
                    ok = (lhs == rhs) if op in ("=", "==") else (lhs != rhs)
                if not ok:
                    continue

        if not terminal:
            if len(sample_lines) < 50:
                sample_lines.append({"doc_id": did, "line": doc["line"]})
        elif terminal.startswith("top "):
            m = re.match(r"top\s+(\d+)\s+(\S+)", terminal)
            if m:
                val = get_field(m.group(2), doc, ext)
                if val:
                    counts[val] += 1
        elif terminal.startswith("count"):
            m = re.match(r"count(?:\s+by\s+(\S+))?", terminal)
            grp = get_field(m.group(1), doc, ext) if (m and m.group(1)) else "*"
            counts[grp or "<missing>"] += 1
        else:
            m = re.match(r"(p50|p95|p99|p999|p99\.9|avg|mean|min|max)\(([^)]+)\)(?:\s+by\s+(\S+))?", terminal)
            if m:
                val = get_field(m.group(2), doc, ext)
                grp = get_field(m.group(3), doc, ext) if m.group(3) else "*"
                if val:
                    try:
                        hist_groups[grp or "<missing>"].append(float(val))
                    except ValueError:
                        pass

    out_rows = []
    metric_label = ""
    is_agg = terminal is not None

    if terminal:
        if terminal.startswith("top "):
            m = re.match(r"top\s+(\d+)\s+(\S+)", terminal)
            n = int(m.group(1)) if m else 10
            metric_label = f"top({m.group(2)})" if m else "top"
            for k, c in counts.most_common(n):
                out_rows.append({"group": k, "value": c, "count": c})
        elif terminal.startswith("count"):
            metric_label = "count"
            for k, c in counts.most_common():
                out_rows.append({"group": k, "value": c, "count": c})
        else:
            m = re.match(r"(p50|p95|p99|p999|p99\.9|avg|mean|min|max)\(([^)]+)\)", terminal)
            fn = m.group(1) if m else "p99"
            metric_label = f"{fn}({m.group(2)})" if m else fn
            for g, vals in hist_groups.items():
                sv = sorted(vals)
                if fn in ("avg", "mean"):
                    v = sum(sv) / len(sv)
                elif fn == "min":
                    v = sv[0]
                elif fn == "max":
                    v = sv[-1]
                else:
                    p = {"p50": 50.0, "p95": 95.0, "p99": 99.0, "p999": 99.9, "p99.9": 99.9}[fn]
                    v = percentile(sv, p)
                out_rows.append({"group": g, "value": round(v, 3), "count": len(sv)})
            out_rows.sort(key=lambda r: r["value"], reverse=True)

    return {
        "success": True,
        "error": "",
        "bitmap_matches": len(matched_ids),
        "rows_scanned": rows_scanned,
        "elapsed_micros": round((time.perf_counter() - t0) * 1e6, 2),
        "is_aggregation": is_agg,
        "metric_label": metric_label,
        "rows": out_rows,
        "lines": sample_lines,
    }


# ---------------------------------------------------------------------------
# Vercel / Local HTTP Request Handler
# ---------------------------------------------------------------------------
class handler(BaseHTTPRequestHandler):
    def _send_json(self, payload: dict, status: int = 200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        global STATE
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)

        if parsed.path == "/api/health":
            return self._send_json({"status": "ok", "runtime": "vercel-python-serverless"})

        if parsed.path == "/api/summary":
            return self._send_json(STATE["summary"])

        if parsed.path == "/api/query":
            q = qs.get("q", [""])[0]
            t0 = time.perf_counter()
            ids = sorted(eval_filter_str(q, STATE["postings"], len(STATE["docs"])))
            elapsed_us = round((time.perf_counter() - t0) * 1e6, 2)
            return self._send_json(
                {
                    "total_matches": len(ids),
                    "elapsed_micros": elapsed_us,
                    "lines": [{"doc_id": i, "line": STATE["docs"][i]["line"]} for i in ids[:50]],
                }
            )

        if parsed.path == "/api/pipe":
            q = qs.get("q", [""])[0]
            try:
                return self._send_json(run_pipe_query(q, STATE))
            except Exception as exc:
                return self._send_json({"success": False, "error": str(exc)}, 200)

        if parsed.path == "/api/trace":
            tid = qs.get("id", [""])[0]
            evts = STATE["traces"].get(tid, [])
            if not evts:
                return self._send_json({"found": False})
            steps = sorted(evts, key=lambda e: (e["timestamp_ms"], e["doc_id"]))
            total_span = float(steps[-1]["timestamp_ms"] - steps[0]["timestamp_ms"]) if len(steps) > 1 else 0.0
            err_idx = next((i for i, s in enumerate(steps) if s["is_err"]), None)
            if err_idx is not None:
                bn_idx = err_idx
                bn_reason = "Error/5xx failure at service step"
            else:
                bn_idx = max(range(len(steps)), key=lambda i: steps[i]["latency_ms"])
                bn_reason = "Highest latency step"
            return self._send_json(
                {
                    "found": True,
                    "trace_id": tid,
                    "total_span_ms": total_span,
                    "bottleneck_step_index": bn_idx,
                    "bottleneck_service": steps[bn_idx]["service"],
                    "bottleneck_reason": bn_reason,
                    "steps": steps,
                }
            )

        if parsed.path == "/api/reset":
            STATE = analyze_logs(build_default_sample_logs())
            return self._send_json(STATE["summary"])

        # Local dev fallback for static index.html
        if parsed.path in ("/", "/index.html"):
            html_path = os.path.join(os.path.dirname(__file__), "..", "public", "index.html")
            if os.path.exists(html_path):
                with open(html_path, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

        self._send_json({"error": "Not Found"}, 404)

    def do_POST(self):
        global STATE
        parsed = urlparse(self.path)
        if parsed.path == "/api/analyze":
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(raw_body)
                logs = data.get("logs", "")
            except json.JSONDecodeError:
                logs = raw_body
            if not logs.strip():
                logs = build_default_sample_logs()
            STATE = analyze_logs(logs)
            return self._send_json(STATE["summary"])
        self._send_json({"error": "Not Found"}, 404)

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Local preview server running at http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), handler).serve_forever()
