#include "log_engine/web_ui.hpp"

#include "log_engine/mapped_file.hpp"
#include "log_engine/pipe_query.hpp"
#include "log_engine/simd_scanner.hpp"

#include <algorithm>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unordered_map>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace log_engine {

namespace {

void json_escape(std::ostringstream& os, std::string_view s) {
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

std::string url_decode(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (std::size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '+') {
            out.push_back(' ');
        } else if (in[i] == '%' && i + 2 < in.size()) {
            auto hex_val = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
                if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
                return -1;
            };
            int h1 = hex_val(in[i + 1]);
            int h2 = hex_val(in[i + 2]);
            if (h1 >= 0 && h2 >= 0) {
                out.push_back(static_cast<char>((h1 << 4) | h2));
                i += 2;
                continue;
            }
            out.push_back(in[i]);
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

std::string get_query_param(std::string_view query, std::string_view key) {
    std::size_t pos = 0;
    while (pos < query.size()) {
        std::size_t amp = query.find('&', pos);
        std::string_view pair = (amp == std::string_view::npos) ? query.substr(pos)
                                                                : query.substr(pos, amp - pos);
        std::size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
            return url_decode(pair.substr(eq + 1));
        }
        if (amp == std::string_view::npos) break;
        pos = amp + 1;
    }
    return "";
}

std::string http_response(int status, const char* content_type, const std::string& body) {
    const char* status_text = (status == 200) ? "OK" : (status == 404) ? "Not Found" : "Bad Request";
    std::ostringstream os;
    os << "HTTP/1.1 " << status << " " << status_text << "\r\n"
       << "Content-Type: " << content_type << "\r\n"
       << "Content-Length: " << body.size() << "\r\n"
       << "Connection: close\r\n\r\n"
       << body;
    return os.str();
}

const char* kHtmlDashboard = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Log Anomaly & Trace Engine</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background:#0b1020; color:#e6edf3; margin:0; padding:20px; }
  h1, h2 { color:#79c0ff; margin-top:0; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:12px; margin-bottom:20px; }
  .card { background:#141b2d; border:1px solid #26314d; border-radius:8px; padding:14px; }
  .metric { font-size:22px; font-weight:700; color:#56d364; }
  .panel { background:#141b2d; border:1px solid #26314d; border-radius:8px; padding:16px; margin-bottom:18px; }
  input { background:#0b1020; color:#e6edf3; border:1px solid #303d5c; border-radius:6px; padding:8px 10px; width:420px; max-width:75%; }
  button { background:#238636; color:#fff; border:none; border-radius:6px; padding:8px 14px; cursor:pointer; font-weight:600; }
  button:hover { background:#2ea043; }
  pre, code { background:#0b1020; padding:8px; border-radius:6px; overflow-x:auto; font-size:12px; display:block; }
  .badge { display:inline-block; padding:2px 8px; border-radius:12px; font-size:11px; font-weight:700; }
  .err { background:#6e1d26; color:#ff7b72; }
  .warn { background:#5a3e10; color:#d29922; }
  .ok { background:#1b4721; color:#56d364; }
  .step { border-left:3px solid #303d5c; padding:6px 10px; margin:6px 0; background:#0f1628; }
  .step.bottleneck { border-left-color:#f85149; background:#2b1218; }
  a.trace-link { color:#79c0ff; cursor:pointer; text-decoration:underline; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid #222b44; }
</style>
</head>
<body>
  <h1>Log File Analyzer &amp; Real-Time Anomaly Engine</h1>
  <div id="metrics" class="grid"></div>

  <div class="panel">
    <h2>Roaring Bitmap &amp; Pipe-Based Query Engine (SPL / LogQL-Lite)</h2>
    <input id="qInput" value='service:checkout level:ERROR | extract "err_code=(?P<code>\w+)" | top 5 code' placeholder="e.g. endpoint:/api/v1/checkout | p99(latency_ms) by region" />
    <button onclick="runQuery()">Run Query</button>
    <div id="qMeta" style="margin-top:8px;font-size:13px;color:#8b949e;"></div>
    <div id="qResults"></div>
  </div>

  <div class="panel">
    <h2>Distributed Trace &amp; Session Reconstruction (Click any trace_id)</h2>
    <input id="traceInput" placeholder="Enter trace_id (or click an anomalous trace below)" />
    <button onclick="loadTrace(document.getElementById('traceInput').value)">Reconstruct Timeline</button>
    <div id="traceView" style="margin-top:10px;"></div>
  </div>

  <div class="panel">
    <h2>Root-Cause Attribution, HDR Latency Histograms &amp; Sigma-Lite Security Alerts</h2>
    <div id="rca"></div>
    <div id="latency" style="margin-top:10px;"></div>
    <div id="security" style="margin-top:10px;"></div>
  </div>

  <div class="panel">
    <h2>Incident Blackbox Snapshots (60s Pre-Crash Context + Alerts)</h2>
    <div id="incidents"></div>
  </div>

  <div class="panel">
    <h2>Drain Canonical Templates &amp; Brand-New Error Signatures</h2>
    <div id="templates"></div>
  </div>

<script>
async function loadSummary() {
  const res = await fetch('/api/summary');
  const d = await res.json();
  document.getElementById('metrics').innerHTML = `
    <div class="card"><div>Lines / Throughput</div><div class="metric">${d.total_lines.toLocaleString()} (${d.throughput_gb_per_sec.toFixed(2)} GB/s)</div></div>
    <div class="card"><div>Drain Clusters</div><div class="metric">${d.cluster_count} (${d.new_error_signatures.length} new err)</div></div>
    <div class="card"><div>PII Redacted Lines</div><div class="metric">${d.redaction.lines_modified}</div></div>
    <div class="card"><div>Roaring Index RAM</div><div class="metric">${(d.index_memory_bytes/1024).toFixed(1)} KB (${d.index_terms} terms)</div></div>
  `;

  document.getElementById('rca').innerHTML = (d.root_cause_reports || []).slice(0, 4).map(r =>
    `<div class="card" style="margin-bottom:6px;"><span class="badge warn">ROOT CAUSE</span> <strong>${r.service}</strong>: ${r.human_summary}</div>`
  ).join('') || '<em>No root-cause attributions triggered.</em>';

  let lHtml = '<table><tr><th>Endpoint</th><th>Count</th><th>p50</th><th>p95</th><th>p99</th><th>p99.9</th><th>Max</th></tr>';
  for (const h of (d.latency_summaries || [])) {
    lHtml += `<tr><td>${h.service} ${h.route}</td><td>${h.count}</td><td>${h.p50_ms.toFixed(1)}ms</td><td>${h.p95_ms.toFixed(1)}ms</td><td>${h.p99_ms.toFixed(1)}ms</td><td>${h.p999_ms.toFixed(1)}ms</td><td>${h.max_ms.toFixed(1)}ms</td></tr>`;
  }
  lHtml += '</table>';
  document.getElementById('latency').innerHTML = (d.latency_summaries && d.latency_summaries.length) ? lHtml : '';

  document.getElementById('security').innerHTML = (d.security_alerts || []).map(s =>
    `<div class="card" style="margin-top:6px;"><span class="badge err">${s.rule}</span> <strong>${s.entity}</strong>: ${s.summary}</div>`
  ).join('');

  let incHtml = '';
  for (const s of d.incident_snapshots) {
    const tr = s.trace_id ? `<a class="trace-link" onclick="loadTrace('${s.trace_id}')">${s.trace_id}</a>` : 'n/a';
    incHtml += `<div class="card" style="margin-bottom:8px;">
      <span class="badge err">${s.trigger_type}</span>
      <strong>${s.service} ${s.route}</strong> | trace_id: ${tr} | z=${s.z_score.toFixed(2)} | context_lines=${s.context_lines.length}
      <div style="color:#8b949e;font-size:12px;margin:4px 0;">${s.summary}</div>
      <pre>${s.context_lines.slice(-6).map(x => x.redacted_line).join('\n')}</pre>
    </div>`;
  }
  document.getElementById('incidents').innerHTML = incHtml || '<em>No incident snapshots triggered.</em>';

  let tHtml = '<table><tr><th>ID</th><th>Count</th><th>Type</th><th>Template</th></tr>';
  for (const c of d.top_clusters) {
    tHtml += `<tr><td>#${c.id}</td><td>${c.count}</td><td>${c.is_error ? '<span class="badge err">ERR</span>' : '<span class="badge ok">INFO</span>'}</td><td><code>${c.template}</code></td></tr>`;
  }
  tHtml += '</table>';
  if (d.error_trace_ids.length) {
    tHtml += '<p>Anomalous traces: ' + d.error_trace_ids.map(t => `<a class="trace-link" onclick="loadTrace('${t}')">${t}</a>`).join(', ') + '</p>';
  }
  document.getElementById('templates').innerHTML = tHtml;
}

async function runQuery() {
  const q = document.getElementById('qInput').value;
  if (q.includes('|')) {
    const res = await fetch('/api/pipe?q=' + encodeURIComponent(q));
    const d = await res.json();
    if (!d.success) {
      document.getElementById('qMeta').innerText = 'Query error: ' + d.error;
      document.getElementById('qResults').innerHTML = '';
      return;
    }
    document.getElementById('qMeta').innerText = `Bitmap matched ${d.bitmap_matches} docs, scanned ${d.rows_scanned} rows in ${d.elapsed_micros.toFixed(1)} µs`;
    if (d.is_aggregation) {
      let tbl = `<table><tr><th>Group</th><th>${d.metric_label}</th><th>Count</th></tr>`;
      for (const r of d.rows) tbl += `<tr><td><code>${r.group}</code></td><td>${r.value.toFixed(2)}</td><td>${r.count}</td></tr>`;
      tbl += '</table>';
      document.getElementById('qResults').innerHTML = tbl;
    } else {
      document.getElementById('qResults').innerHTML = d.lines.map(l => `<div style="margin:4px 0;font-family:monospace;font-size:12px;">#${l.doc_id} ${l.line}</div>`).join('');
    }
    return;
  }
  const res = await fetch('/api/query?q=' + encodeURIComponent(q));
  const d = await res.json();
  document.getElementById('qMeta').innerText = `Matched ${d.total_matches} docs in ${d.elapsed_micros.toFixed(1)} µs (showing ${d.lines.length})`;
  document.getElementById('qResults').innerHTML = d.lines.map(l => {
    const m = l.line.match(/(?:trace_id|request_id|correlation_id)=([^\s]+)/);
    const link = m ? `<a class="trace-link" onclick="loadTrace('${m[1]}')">[Trace ${m[1]}]</a> ` : '';
    return `<div style="margin:4px 0;font-family:monospace;font-size:12px;">#${l.doc_id} ${link}${l.line}</div>`;
  }).join('');
}

async function loadTrace(tid) {
  if (!tid) return;
  document.getElementById('traceInput').value = tid;
  const res = await fetch('/api/trace?id=' + encodeURIComponent(tid));
  const d = await res.json();
  if (!d.found) {
    document.getElementById('traceView').innerHTML = '<em>Trace not found.</em>';
    return;
  }
  let html = `<div><strong>Trace:</strong> ${d.trace_id} | <strong>Total Span:</strong> ${d.total_span_ms.toFixed(1)} ms | <strong>Bottleneck:</strong> <span class="badge err">${d.bottleneck_service}</span> (${d.bottleneck_reason})</div>`;
  d.steps.forEach((s, idx) => {
    const cls = idx === d.bottleneck_step_index ? 'step bottleneck' : 'step';
    html += `<div class="${cls}"><strong>[${idx+1}] ${s.service} ${s.route}</strong> (status=${s.http_status}, latency=${s.latency_ms}ms)<div><code>${s.redacted_line}</code></div></div>`;
  });
  document.getElementById('traceView').innerHTML = html;
}

loadSummary();
</script>
</body>
</html>)HTML";

}  // namespace

WebUiServer::WebUiServer(const PipelineResult& result, const std::string& log_file_path)
    : result_(result), log_file_path_(log_file_path) {}

std::string WebUiServer::handle_http_request(const std::string& raw_request) const {
    std::istringstream req_stream(raw_request);
    std::string method, target;
    req_stream >> method >> target;

    std::string path = target;
    std::string query;
    const std::size_t qpos = target.find('?');
    if (qpos != std::string::npos) {
        path = target.substr(0, qpos);
        query = target.substr(qpos + 1);
    }

    if (path == "/" || path == "/index.html") {
        return http_response(200, "text/html; charset=utf-8", kHtmlDashboard);
    }

    if (path == "/api/summary") {
        std::ostringstream os;
        os << "{";
        os << "\"total_lines\":" << result_.total_lines
           << ",\"error_lines\":" << result_.error_lines
           << ",\"throughput_gb_per_sec\":" << result_.throughput_gb_per_sec
           << ",\"cluster_count\":" << result_.cluster_count
           << ",\"index_terms\":" << (result_.inverted_index ? result_.inverted_index->term_count() : 0)
           << ",\"index_memory_bytes\":" << (result_.inverted_index ? result_.inverted_index->exact_bitmap_memory_bytes() : 0)
           << ",\"redaction\":{\"lines_scanned\":" << result_.redaction_stats.lines_scanned
           << ",\"lines_modified\":" << result_.redaction_stats.lines_modified
           << ",\"api_keys_masked\":" << result_.redaction_stats.api_keys_masked
           << ",\"jwt_bearer_masked\":" << result_.redaction_stats.jwt_bearer_masked
           << ",\"credit_cards_masked\":" << result_.redaction_stats.credit_cards_masked
           << ",\"emails_hashed\":" << result_.redaction_stats.emails_hashed
           << ",\"ips_hashed\":" << result_.redaction_stats.ips_hashed << "}";

        os << ",\"top_clusters\":[";
        for (std::size_t i = 0; i < result_.top_clusters.size(); ++i) {
            if (i > 0) os << ',';
            const auto& c = result_.top_clusters[i];
            os << "{\"id\":" << c.id << ",\"count\":" << c.count
               << ",\"is_error\":" << (c.is_error_signature ? "true" : "false") << ",\"template\":";
            json_escape(os, c.template_string());
            os << "}";
        }
        os << "]";

        os << ",\"new_error_signatures\":[";
        for (std::size_t i = 0; i < result_.new_error_signatures.size(); ++i) {
            if (i > 0) os << ',';
            os << "{\"cluster_id\":" << result_.new_error_signatures[i].cluster_id << ",\"template\":";
            json_escape(os, result_.new_error_signatures[i].template_str);
            os << "}";
        }
        os << "]";

        os << ",\"error_trace_ids\":[";
        if (result_.trace_index) {
            auto tids = result_.trace_index->error_trace_ids(20);
            for (std::size_t i = 0; i < tids.size(); ++i) {
                if (i > 0) os << ',';
                json_escape(os, tids[i]);
            }
        }
        os << "]";

        os << ",\"root_cause_reports\":[";
        for (std::size_t i = 0; i < result_.root_cause_reports.size(); ++i) {
            if (i > 0) os << ',';
            const auto& r = result_.root_cause_reports[i];
            os << "{\"service\":";
            json_escape(os, r.service);
            os << ",\"human_summary\":";
            json_escape(os, r.human_summary);
            os << ",\"correlated_deploy\":";
            json_escape(os, r.correlated_deploy);
            os << "}";
        }
        os << "]";

        os << ",\"latency_summaries\":[";
        for (std::size_t i = 0; i < result_.latency_summaries.size(); ++i) {
            if (i > 0) os << ',';
            const auto& h = result_.latency_summaries[i];
            os << "{\"service\":";
            json_escape(os, h.service);
            os << ",\"route\":";
            json_escape(os, h.route);
            os << ",\"count\":" << h.count
               << ",\"p50_ms\":" << h.p50_ms
               << ",\"p95_ms\":" << h.p95_ms
               << ",\"p99_ms\":" << h.p99_ms
               << ",\"p999_ms\":" << h.p999_ms
               << ",\"max_ms\":" << h.max_ms << "}";
        }
        os << "]";

        os << ",\"security_alerts\":[";
        for (std::size_t i = 0; i < result_.security_alerts.size(); ++i) {
            if (i > 0) os << ',';
            const auto& s = result_.security_alerts[i];
            os << "{\"rule\":";
            json_escape(os, security_rule_to_string(s.rule));
            os << ",\"entity\":";
            json_escape(os, s.entity);
            os << ",\"summary\":";
            json_escape(os, s.summary);
            os << "}";
        }
        os << "]";

        os << ",\"incident_snapshots\":[";
        for (std::size_t i = 0; i < result_.incident_snapshots.size(); ++i) {
            if (i > 0) os << ',';
            const auto& s = result_.incident_snapshots[i];
            os << "{\"snapshot_id\":" << s.snapshot_id
               << ",\"trigger_type\":";
            json_escape(os, s.trigger_type);
            os << ",\"service\":";
            json_escape(os, s.service);
            os << ",\"route\":";
            json_escape(os, s.route);
            os << ",\"trace_id\":";
            json_escape(os, s.trace_id);
            os << ",\"summary\":";
            json_escape(os, s.summary);
            os << ",\"z_score\":" << s.z_score
               << ",\"context_lines\":[";
            for (std::size_t j = 0; j < s.context_lines.size(); ++j) {
                if (j > 0) os << ',';
                os << "{\"doc_id\":" << s.context_lines[j].doc_id << ",\"redacted_line\":";
                json_escape(os, s.context_lines[j].redacted_line);
                os << "}";
            }
            os << "]}";
        }
        os << "]}";
        return http_response(200, "application/json", os.str());
    }

    if (path == "/api/query") {
        const std::string q = get_query_param(query, "q");
        std::ostringstream os;
        if (!result_.inverted_index) {
            os << "{\"total_matches\":0,\"elapsed_micros\":0,\"lines\":[]}";
            return http_response(200, "application/json", os.str());
        }
        const auto qr = result_.inverted_index->query(q, 50);

        // Fetch redacted lines from mmap + redactor for matched doc_ids
        std::unordered_map<std::uint32_t, std::string> lines_map;
        if (!qr.doc_ids.empty() && !log_file_path_.empty()) {
            try {
                MappedFile mf;
                mf.open(log_file_path_);
                SimdLineCursor cursor(mf.view());
                PiiRedactor redactor;
                std::string_view line;
                std::uint32_t doc_id = 0;
                std::size_t idx = 0;
                while (idx < qr.doc_ids.size() && cursor.next(line)) {
                    if (line.empty()) continue;
                    if (doc_id == qr.doc_ids[idx]) {
                        lines_map[doc_id] = redactor.redact_copy(line);
                        ++idx;
                    }
                    ++doc_id;
                }
            } catch (...) {
            }
        }

        os << "{\"total_matches\":" << qr.total_matches
           << ",\"elapsed_micros\":" << qr.elapsed_micros
           << ",\"lines\":[";
        for (std::size_t i = 0; i < qr.doc_ids.size(); ++i) {
            if (i > 0) os << ',';
            const std::uint32_t id = qr.doc_ids[i];
            os << "{\"doc_id\":" << id << ",\"line\":";
            auto it = lines_map.find(id);
            json_escape(os, it != lines_map.end() ? std::string_view(it->second) : std::string_view(""));
            os << "}";
        }
        os << "]}";
        return http_response(200, "application/json", os.str());
    }

    if (path == "/api/pipe") {
        const std::string q = get_query_param(query, "q");
        std::ostringstream os;
        if (!result_.inverted_index) {
            os << "{\"success\":false,\"error\":\"Inverted index disabled\"}";
            return http_response(200, "application/json", os.str());
        }
        const auto pr = PipeQueryEngine::execute(q, *result_.inverted_index, log_file_path_, 50);
        os << "{\"success\":" << (pr.success ? "true" : "false")
           << ",\"error\":";
        json_escape(os, pr.error_message);
        os << ",\"bitmap_matches\":" << pr.bitmap_matches
           << ",\"rows_scanned\":" << pr.rows_scanned
           << ",\"elapsed_micros\":" << pr.elapsed_micros
           << ",\"is_aggregation\":" << (pr.is_aggregation ? "true" : "false")
           << ",\"metric_label\":";
        json_escape(os, pr.metric_label);
        os << ",\"rows\":[";
        for (std::size_t i = 0; i < pr.rows.size(); ++i) {
            if (i > 0) os << ',';
            os << "{\"group\":";
            json_escape(os, pr.rows[i].group_key);
            os << ",\"value\":" << pr.rows[i].value
               << ",\"count\":" << pr.rows[i].count << "}";
        }
        os << "],\"lines\":[";
        for (std::size_t i = 0; i < pr.sample_lines.size(); ++i) {
            if (i > 0) os << ',';
            os << "{\"doc_id\":" << pr.sample_lines[i].first << ",\"line\":";
            json_escape(os, pr.sample_lines[i].second);
            os << "}";
        }
        os << "]}";
        return http_response(200, "application/json", os.str());
    }

    if (path == "/api/trace") {
        const std::string tid = get_query_param(query, "id");
        std::ostringstream os;
        if (!result_.trace_index) {
            os << "{\"found\":false}";
            return http_response(200, "application/json", os.str());
        }
        auto tl = result_.trace_index->reconstruct(tid);
        if (!tl) {
            os << "{\"found\":false}";
            return http_response(200, "application/json", os.str());
        }

        os << "{\"found\":true,\"trace_id\":";
        json_escape(os, tl->trace_id);
        os << ",\"total_span_ms\":" << tl->total_span_ms
           << ",\"has_error\":" << (tl->has_error ? "true" : "false")
           << ",\"bottleneck_step_index\":" << tl->bottleneck_step_index
           << ",\"bottleneck_service\":";
        json_escape(os, tl->bottleneck_service);
        os << ",\"bottleneck_reason\":";
        json_escape(os, tl->bottleneck_reason);
        os << ",\"steps\":[";
        for (std::size_t i = 0; i < tl->steps.size(); ++i) {
            if (i > 0) os << ',';
            const auto& st = tl->steps[i];
            os << "{\"doc_id\":" << st.doc_id
               << ",\"timestamp_ms\":" << st.timestamp_ms
               << ",\"latency_ms\":" << st.latency_ms
               << ",\"http_status\":" << st.http_status
               << ",\"service\":";
            json_escape(os, st.service);
            os << ",\"route\":";
            json_escape(os, st.route);
            os << ",\"redacted_line\":";
            json_escape(os, st.redacted_line);
            os << "}";
        }
        os << "]}";
        return http_response(200, "application/json", os.str());
    }

    return http_response(404, "text/plain", "Not Found");
}

void WebUiServer::serve(std::uint16_t port) {
#ifdef _WIN32
    WSADATA wsa{};
    if (::WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        throw std::runtime_error("WSAStartup failed");
    }
    SOCKET server_fd = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (server_fd == INVALID_SOCKET) {
        ::WSACleanup();
        throw std::runtime_error("socket() failed");
    }
#else
    int server_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        throw std::runtime_error("socket() failed");
    }
#endif

    int opt = 1;
#ifdef _WIN32
    ::setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));
#else
    ::setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
#endif

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);

    if (::bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(server_fd, 16) != 0) {
#ifdef _WIN32
        ::closesocket(server_fd);
        ::WSACleanup();
#else
        ::close(server_fd);
#endif
        throw std::runtime_error("bind/listen failed on port " + std::to_string(port));
    }

    std::cout << "Web UI listening at http://127.0.0.1:" << port << " (Ctrl+C to stop)\n";

    for (;;) {
        auto client_fd = ::accept(server_fd, nullptr, nullptr);
#ifdef _WIN32
        if (client_fd == INVALID_SOCKET) continue;
#else
        if (client_fd < 0) continue;
#endif
        char buf[8192];
        int n = ::recv(client_fd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            const std::string resp = handle_http_request(std::string(buf, static_cast<std::size_t>(n)));
            ::send(client_fd, resp.data(), static_cast<int>(resp.size()), 0);
        }
#ifdef _WIN32
        ::closesocket(client_fd);
#else
        ::close(client_fd);
#endif
    }
}

}  // namespace log_engine
