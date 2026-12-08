#include "log_engine/incident_store.hpp"

#include <sqlite3.h>

#include <cstdio>
#include <stdexcept>

namespace log_engine {

namespace {

Severity parse_sev_str(const char* s) noexcept {
    if (!s) return Severity::Unknown;
    std::string_view sv(s);
    if (sv == "TRACE") return Severity::Trace;
    if (sv == "DEBUG") return Severity::Debug;
    if (sv == "INFO") return Severity::Info;
    if (sv == "WARN") return Severity::Warn;
    if (sv == "ERROR") return Severity::Error;
    if (sv == "FATAL") return Severity::Fatal;
    return Severity::Unknown;
}

void exec_sql(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "sqlite3_exec error";
        sqlite3_free(err);
        throw std::runtime_error("SQLite error: " + msg);
    }
}

}  // namespace

SqliteIncidentStore::~SqliteIncidentStore() {
    close();
}

void SqliteIncidentStore::open(const std::string& db_path) {
    close();
    if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
        std::string err = db_ ? sqlite3_errmsg(db_) : "failed to allocate sqlite3";
        close();
        throw std::runtime_error("SqliteIncidentStore::open failed: " + err);
    }
    init_schema();
}

void SqliteIncidentStore::close() noexcept {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void SqliteIncidentStore::init_schema() {
    exec_sql(db_, "PRAGMA journal_mode=WAL;");
    exec_sql(db_, "PRAGMA synchronous=NORMAL;");
    exec_sql(db_,
             "CREATE TABLE IF NOT EXISTS incidents ("
             "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
             "  snapshot_id INTEGER NOT NULL,"
             "  triggered_ts INTEGER NOT NULL,"
             "  trigger_type TEXT NOT NULL,"
             "  service TEXT NOT NULL,"
             "  route TEXT NOT NULL,"
             "  trace_id TEXT NOT NULL,"
             "  summary TEXT NOT NULL,"
             "  z_score REAL NOT NULL,"
             "  baseline_mean REAL NOT NULL,"
             "  observed_count INTEGER NOT NULL,"
             "  webhook_json TEXT NOT NULL"
             ");");
    exec_sql(db_,
             "CREATE TABLE IF NOT EXISTS incident_context_logs ("
             "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
             "  incident_id INTEGER NOT NULL,"
             "  doc_id INTEGER NOT NULL,"
             "  timestamp_sec INTEGER NOT NULL,"
             "  severity TEXT NOT NULL,"
             "  service TEXT NOT NULL,"
             "  route TEXT NOT NULL,"
             "  trace_id TEXT NOT NULL,"
             "  redacted_line TEXT NOT NULL,"
             "  FOREIGN KEY(incident_id) REFERENCES incidents(id)"
             ");");
    exec_sql(db_,
             "CREATE INDEX IF NOT EXISTS idx_context_incident_id ON incident_context_logs(incident_id);");
}

std::int64_t SqliteIncidentStore::save_snapshot(const IncidentSnapshot& snap) {
    if (!db_) {
        throw std::runtime_error("SqliteIncidentStore is not open");
    }

    exec_sql(db_, "BEGIN IMMEDIATE;");
    try {
        const char* ins_inc =
            "INSERT INTO incidents (snapshot_id, triggered_ts, trigger_type, service, route, "
            "trace_id, summary, z_score, baseline_mean, observed_count, webhook_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db_, ins_inc, -1, &stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }

        const std::string webhook = snap.to_webhook_json();
        sqlite3_bind_int64(stmt, 1, static_cast<sqlite3_int64>(snap.snapshot_id));
        sqlite3_bind_int64(stmt, 2, static_cast<sqlite3_int64>(snap.triggered_ts));
        sqlite3_bind_text(stmt, 3, snap.trigger_type.c_str(), static_cast<int>(snap.trigger_type.size()), SQLITE_STATIC);
        sqlite3_bind_text(stmt, 4, snap.service.c_str(), static_cast<int>(snap.service.size()), SQLITE_STATIC);
        sqlite3_bind_text(stmt, 5, snap.route.c_str(), static_cast<int>(snap.route.size()), SQLITE_STATIC);
        sqlite3_bind_text(stmt, 6, snap.trace_id.c_str(), static_cast<int>(snap.trace_id.size()), SQLITE_STATIC);
        sqlite3_bind_text(stmt, 7, snap.summary.c_str(), static_cast<int>(snap.summary.size()), SQLITE_STATIC);
        sqlite3_bind_double(stmt, 8, snap.z_score);
        sqlite3_bind_double(stmt, 9, snap.baseline_mean);
        sqlite3_bind_int64(stmt, 10, static_cast<sqlite3_int64>(snap.observed_count));
        sqlite3_bind_text(stmt, 11, webhook.c_str(), static_cast<int>(webhook.size()), SQLITE_STATIC);

        if (sqlite3_step(stmt) != SQLITE_DONE) {
            std::string err = sqlite3_errmsg(db_);
            sqlite3_finalize(stmt);
            throw std::runtime_error(err);
        }
        sqlite3_finalize(stmt);

        const std::int64_t row_id = static_cast<std::int64_t>(sqlite3_last_insert_rowid(db_));

        const char* ins_ctx =
            "INSERT INTO incident_context_logs "
            "(incident_id, doc_id, timestamp_sec, severity, service, route, trace_id, redacted_line) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?);";
        sqlite3_stmt* ctx_stmt = nullptr;
        if (sqlite3_prepare_v2(db_, ins_ctx, -1, &ctx_stmt, nullptr) != SQLITE_OK) {
            throw std::runtime_error(sqlite3_errmsg(db_));
        }

        for (const auto& e : snap.context_lines) {
            const char* sev_str = severity_to_string(e.severity);
            sqlite3_reset(ctx_stmt);
            sqlite3_clear_bindings(ctx_stmt);
            sqlite3_bind_int64(ctx_stmt, 1, row_id);
            sqlite3_bind_int64(ctx_stmt, 2, static_cast<sqlite3_int64>(e.doc_id));
            sqlite3_bind_int64(ctx_stmt, 3, static_cast<sqlite3_int64>(e.timestamp_sec));
            sqlite3_bind_text(ctx_stmt, 4, sev_str, -1, SQLITE_STATIC);
            sqlite3_bind_text(ctx_stmt, 5, e.service.c_str(), static_cast<int>(e.service.size()), SQLITE_STATIC);
            sqlite3_bind_text(ctx_stmt, 6, e.route.c_str(), static_cast<int>(e.route.size()), SQLITE_STATIC);
            sqlite3_bind_text(ctx_stmt, 7, e.trace_id.c_str(), static_cast<int>(e.trace_id.size()), SQLITE_STATIC);
            sqlite3_bind_text(ctx_stmt, 8, e.redacted_line.c_str(), static_cast<int>(e.redacted_line.size()), SQLITE_STATIC);
            if (sqlite3_step(ctx_stmt) != SQLITE_DONE) {
                std::string err = sqlite3_errmsg(db_);
                sqlite3_finalize(ctx_stmt);
                throw std::runtime_error(err);
            }
        }
        sqlite3_finalize(ctx_stmt);

        exec_sql(db_, "COMMIT;");
        return row_id;
    } catch (...) {
        sqlite3_exec(db_, "ROLLBACK;", nullptr, nullptr, nullptr);
        throw;
    }
}

std::vector<IncidentSnapshot> SqliteIncidentStore::list_incidents(std::size_t limit) const {
    std::vector<IncidentSnapshot> out;
    if (!db_) return out;

    const char* sql =
        "SELECT id, snapshot_id, triggered_ts, trigger_type, service, route, "
        "trace_id, summary, z_score, baseline_mean, observed_count "
        "FROM incidents ORDER BY id DESC LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return out;
    }
    sqlite3_bind_int64(stmt, 1, static_cast<sqlite3_int64>(limit));

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const std::int64_t row_id = sqlite3_column_int64(stmt, 0);
        auto full = get_incident(row_id);
        if (full) out.push_back(std::move(*full));
    }
    sqlite3_finalize(stmt);
    return out;
}

std::optional<IncidentSnapshot> SqliteIncidentStore::get_incident(std::int64_t row_id) const {
    if (!db_) return std::nullopt;

    const char* sql =
        "SELECT snapshot_id, triggered_ts, trigger_type, service, route, "
        "trace_id, summary, z_score, baseline_mean, observed_count "
        "FROM incidents WHERE id = ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) != SQLITE_OK) {
        return std::nullopt;
    }
    sqlite3_bind_int64(stmt, 1, row_id);

    if (sqlite3_step(stmt) != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return std::nullopt;
    }

    auto col_str = [&](int idx) -> std::string {
        const unsigned char* txt = sqlite3_column_text(stmt, idx);
        return txt ? reinterpret_cast<const char*>(txt) : "";
    };

    IncidentSnapshot snap;
    snap.snapshot_id = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 0));
    snap.triggered_ts = sqlite3_column_int64(stmt, 1);
    snap.trigger_type = col_str(2);
    snap.service = col_str(3);
    snap.route = col_str(4);
    snap.trace_id = col_str(5);
    snap.summary = col_str(6);
    snap.z_score = sqlite3_column_double(stmt, 7);
    snap.baseline_mean = sqlite3_column_double(stmt, 8);
    snap.observed_count = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 9));
    sqlite3_finalize(stmt);

    const char* ctx_sql =
        "SELECT doc_id, timestamp_sec, severity, service, route, trace_id, redacted_line "
        "FROM incident_context_logs WHERE incident_id = ? ORDER BY id ASC;";
    sqlite3_stmt* cstmt = nullptr;
    if (sqlite3_prepare_v2(db_, ctx_sql, -1, &cstmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(cstmt, 1, row_id);
        while (sqlite3_step(cstmt) == SQLITE_ROW) {
            auto ccol = [&](int idx) -> std::string {
                const unsigned char* txt = sqlite3_column_text(cstmt, idx);
                return txt ? reinterpret_cast<const char*>(txt) : "";
            };
            BlackboxEntry e;
            e.doc_id = static_cast<std::uint32_t>(sqlite3_column_int64(cstmt, 0));
            e.timestamp_sec = sqlite3_column_int64(cstmt, 1);
            e.severity = parse_sev_str(reinterpret_cast<const char*>(sqlite3_column_text(cstmt, 2)));
            e.service = ccol(3);
            e.route = ccol(4);
            e.trace_id = ccol(5);
            e.redacted_line = ccol(6);
            snap.context_lines.push_back(std::move(e));
        }
        sqlite3_finalize(cstmt);
    }

    return snap;
}

std::uint64_t SqliteIncidentStore::count_incidents() const {
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM incidents;", -1, &stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    std::uint64_t cnt = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        cnt = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return cnt;
}

std::uint64_t SqliteIncidentStore::count_context_logs() const {
    if (!db_) return 0;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM incident_context_logs;", -1, &stmt, nullptr) != SQLITE_OK) {
        return 0;
    }
    std::uint64_t cnt = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        cnt = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 0));
    }
    sqlite3_finalize(stmt);
    return cnt;
}

WebhookDispatcher::WebhookDispatcher(std::string webhook_url, bool live_http_post)
    : webhook_url_(std::move(webhook_url)), live_http_post_(live_http_post) {}

bool WebhookDispatcher::dispatch(const IncidentSnapshot& snap) {
    WebhookRecord rec;
    rec.url = webhook_url_;
    rec.json_payload = snap.to_webhook_json();

    if (live_http_post_ && !webhook_url_.empty()) {
        // Basic URL character check before invoking curl via popen
        bool safe_url = (webhook_url_.rfind("https://", 0) == 0 || webhook_url_.rfind("http://", 0) == 0);
        for (char c : webhook_url_) {
            if (c == '"' || c == '\'' || c == ';' || c == '|' || c == '&' || c == '`' || c == '$') {
                safe_url = false;
                break;
            }
        }
        if (safe_url) {
            std::string cmd = "curl -sS -o NUL -X POST -H \"Content-Type: application/json\" --data-binary @- \"" +
                              webhook_url_ + "\"";
#ifndef _WIN32
            cmd = "curl -sS -o /dev/null -X POST -H \"Content-Type: application/json\" --data-binary @- \"" +
                  webhook_url_ + "\"";
#endif
#ifdef _WIN32
            FILE* pipe = ::_popen(cmd.c_str(), "w");
#else
            FILE* pipe = ::popen(cmd.c_str(), "w");
#endif
            if (pipe) {
                std::fwrite(rec.json_payload.data(), 1, rec.json_payload.size(), pipe);
#ifdef _WIN32
                rec.exit_code = ::_pclose(pipe);
#else
                rec.exit_code = ::pclose(pipe);
#endif
                rec.delivered = (rec.exit_code == 0);
            }
        }
    } else {
        rec.delivered = true;  // Captured/dry-run mode
    }

    history_.push_back(std::move(rec));
    return history_.back().delivered;
}

}  // namespace log_engine
