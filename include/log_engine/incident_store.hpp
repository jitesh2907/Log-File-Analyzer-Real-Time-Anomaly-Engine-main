#pragma once

#include "log_engine/blackbox_buffer.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace log_engine {

/**
 * @brief SQLite persistence store for frozen Tail-Based Incident Blackbox Snapshots.
 */
class SqliteIncidentStore {
public:
    SqliteIncidentStore() = default;
    ~SqliteIncidentStore();

    SqliteIncidentStore(const SqliteIncidentStore&) = delete;
    SqliteIncidentStore& operator=(const SqliteIncidentStore&) = delete;

    void open(const std::string& db_path);
    void close() noexcept;

    [[nodiscard]] bool is_open() const noexcept { return db_ != nullptr; }

    /**
     * @brief Persist an IncidentSnapshot and all its redacted pre-crash context lines.
     * @return Inserted SQLite row ID.
     */
    std::int64_t save_snapshot(const IncidentSnapshot& snap);

    [[nodiscard]] std::vector<IncidentSnapshot> list_incidents(std::size_t limit = 50) const;
    [[nodiscard]] std::optional<IncidentSnapshot> get_incident(std::int64_t row_id) const;
    [[nodiscard]] std::uint64_t count_incidents() const;
    [[nodiscard]] std::uint64_t count_context_logs() const;

private:
    void init_schema();

    sqlite3* db_ = nullptr;
};

struct WebhookRecord {
    std::string url;
    std::string json_payload;
    bool delivered = false;
    int exit_code = 0;
};

/**
 * @brief Structured JSON Webhook Alert Dispatcher (Slack / Discord compatible).
 */
class WebhookDispatcher {
public:
    explicit WebhookDispatcher(std::string webhook_url = "", bool live_http_post = false);

    /**
     * @brief Dispatch an incident snapshot webhook alert.
     */
    bool dispatch(const IncidentSnapshot& snap);

    [[nodiscard]] const std::vector<WebhookRecord>& history() const noexcept { return history_; }

private:
    std::string webhook_url_;
    bool live_http_post_ = false;
    std::vector<WebhookRecord> history_;
};

}  // namespace log_engine
