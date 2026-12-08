#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace log_engine {

struct RedactionConfig {
    bool redact_api_keys = true;
    bool redact_jwt_and_bearer = true;
    bool redact_credit_cards = true;
    bool hash_emails = true;
    bool hash_ips = true;
    bool redact_kv_secrets = true;
};

struct RedactionStats {
    std::uint64_t lines_scanned = 0;
    std::uint64_t lines_modified = 0;
    std::uint64_t api_keys_masked = 0;
    std::uint64_t jwt_bearer_masked = 0;
    std::uint64_t credit_cards_masked = 0;
    std::uint64_t emails_hashed = 0;
    std::uint64_t ips_hashed = 0;
    std::uint64_t kv_secrets_masked = 0;
};

/**
 * @brief Deterministic Aho-Corasick + DFA Multi-Pattern Match Engine.
 *
 * Compiles prefix/trigger literals into a failure-linked trie (Aho-Corasick)
 * for O(N) single-pass matching.
 */
class AhoCorasick {
public:
    struct Match {
        std::size_t start = 0;
        std::size_t end = 0;
        int pattern_id = -1;
    };

    AhoCorasick();

    void add_pattern(std::string_view pattern, int pattern_id);
    void build();

    void find_all(std::string_view text, std::vector<Match>& out) const;

private:
    struct Node {
        std::array<int, 256> next;
        int fail = 0;
        int pattern_id = -1;
        std::size_t pattern_len = 0;
        Node() { next.fill(-1); }
    };

    std::vector<Node> nodes_;
    bool built_ = false;
};

/**
 * @brief In-Flight PII & Secret Redaction Scanner.
 *
 * Scans log lines during ingestion before Drain sample storage, inverted indexing,
 * or SQLite incident snapshots. Uses Aho-Corasick for secret prefixes/JWT/Bearer/KV
 * triggers and deterministic DFA + Luhn checks for credit cards, emails, and IPv4.
 */
class PiiRedactor {
public:
    explicit PiiRedactor(RedactionConfig config = {});

    /**
     * @brief Redact PII/secrets in `line`.
     * @return true if redactions were applied (`out_redacted` populated);
     *         false if `line` is clean (zero-copy fast path: caller can use `line` directly).
     */
    bool redact(std::string_view line, std::string& out_redacted, RedactionStats* stats = nullptr) const;

    /**
     * @brief Always returns a redacted std::string copy.
     */
    [[nodiscard]] std::string redact_copy(std::string_view line, RedactionStats* stats = nullptr) const;

    [[nodiscard]] static bool luhn_valid(std::string_view digits) noexcept;

private:
    enum PatternKind : int {
        kPatSkLive = 1,
        kPatSkLiveUs = 2,
        kPatSkTest = 3,
        kPatAwsKey = 4,
        kPatGhp = 5,
        kPatSlack = 6,
        kPatBearer = 7,
        kPatJwt = 8,
        kPatKvSecret = 9,
    };

    RedactionConfig config_;
    AhoCorasick ac_;
};

}  // namespace log_engine
