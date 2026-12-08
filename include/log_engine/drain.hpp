#pragma once

#include "log_engine/log_record.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace log_engine {

struct DrainConfig {
    std::size_t depth = 4;               // Parse tree depth (including length layer -> depth-2 prefix tokens)
    double sim_threshold = 0.5;          // Minimum token similarity [0.0, 1.0] to merge into existing cluster
    std::size_t max_children = 100;      // Max children per internal node before collapsing into <*>
    std::size_t max_clusters = 0;        // 0 = unlimited
    bool mask_alnum_ids = true;          // Mask dynamic IDs like pod-7a, req-91f, worker_02 upfront
    Severity signature_alert_min_severity = Severity::Error;
};

struct LogCluster {
    std::uint64_t id = 0;
    std::vector<std::string> template_tokens;
    std::uint64_t count = 0;
    std::int64_t first_seen_ts = 0;
    std::int64_t last_seen_ts = 0;
    bool is_error_signature = false;
    Severity first_severity = Severity::Unknown;
    std::uint16_t first_http_status = 0;
    std::string first_service;
    std::string first_route;
    std::string sample_line;

    [[nodiscard]] std::string template_string() const;
};

struct NewSignatureEvent {
    std::uint64_t cluster_id = 0;
    std::int64_t timestamp_sec = 0;
    Severity severity = Severity::Unknown;
    std::uint16_t http_status = 0;
    std::string service;
    std::string route;
    std::string template_str;
    std::string sample_line;
};

struct DrainMatchResult {
    std::uint64_t cluster_id = 0;
    bool created_new_cluster = false;
    bool triggered_new_error_signature = false;
};

/**
 * @brief Online Drain Log Pattern Clustering Engine.
 *
 * Strips variable tokens (IPs, UUIDs, timestamps, numbers, hex hashes, pod/node IDs)
 * in real time without regex overhead, maintains a fixed-depth parse tree,
 * merges matching templates into canonical patterns (`User <*> failed checkout on <*>`),
 * and immediately flags Brand-New Error Signatures when unseen error templates appear.
 */
class DrainParser {
public:
    explicit DrainParser(DrainConfig config = {});

    /**
     * @brief Ingest a parsed LogRecord and raw line, returning cluster assignment and alert status.
     */
    DrainMatchResult parse(const LogRecord& rec, std::string_view raw_line);

    /**
     * @brief Convenience overload for raw message strings (without parsed LogRecord metadata).
     */
    DrainMatchResult parse_message(std::string_view message,
                                   Severity sev = Severity::Info,
                                   std::int64_t ts = 0);

    /**
     * @brief Mask a single token if it represents a dynamic variable (number, IP, UUID, timestamp, hex, ID).
     */
    [[nodiscard]] static bool is_variable_token(std::string_view token, bool mask_alnum_ids = true) noexcept;

    [[nodiscard]] const std::vector<std::unique_ptr<LogCluster>>& clusters() const noexcept {
        return clusters_;
    }

    [[nodiscard]] const std::vector<NewSignatureEvent>& new_error_signatures() const noexcept {
        return new_signatures_;
    }

    [[nodiscard]] std::vector<const LogCluster*> top_clusters(std::size_t limit = 20) const;

    [[nodiscard]] std::size_t cluster_count() const noexcept { return clusters_.size(); }
    [[nodiscard]] std::uint64_t total_lines_parsed() const noexcept { return total_lines_; }

    /**
     * @brief Merge another DrainParser's clusters into this one (used after multi-worker sharded runs).
     */
    void merge_from(const DrainParser& other);

private:
    struct Node {
        std::unordered_map<std::string, std::unique_ptr<Node>> children;
        std::vector<LogCluster*> leaf_clusters;
    };

    Node* tree_search(const std::vector<std::string>& tokens) const;
    void add_cluster_to_tree(LogCluster* cluster);
    LogCluster* fast_match(const std::vector<LogCluster*>& candidates,
                           const std::vector<std::string>& tokens) const noexcept;
    void tokenize_and_mask(std::string_view msg, std::vector<std::string>& out_tokens) const;

    DrainConfig config_;
    std::unordered_map<std::size_t, std::unique_ptr<Node>> length_roots_;
    std::vector<std::unique_ptr<LogCluster>> clusters_;
    std::vector<NewSignatureEvent> new_signatures_;
    std::uint64_t next_cluster_id_ = 1;
    std::uint64_t total_lines_ = 0;

    // Reusable scratch vector to eliminate per-line heap churn
    mutable std::vector<std::string> scratch_tokens_;
};

}  // namespace log_engine
