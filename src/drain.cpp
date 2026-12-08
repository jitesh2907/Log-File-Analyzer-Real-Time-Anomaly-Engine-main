#include "log_engine/drain.hpp"

#include <algorithm>
#include <cctype>

namespace log_engine {

namespace {

inline constexpr const char* kWildcard = "<*>";

[[nodiscard]] inline bool is_digit_ch(char c) noexcept {
    return c >= '0' && c <= '9';
}

[[nodiscard]] inline bool is_hex_ch(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] inline bool is_number_or_unit(std::string_view t) noexcept {
    if (t.empty()) return false;
    std::size_t i = 0;
    if (t[i] == '+' || t[i] == '-') {
        ++i;
        if (i == t.size()) return false;
    }
    bool saw_digit = false;
    bool saw_dot = false;
    while (i < t.size()) {
        const char c = t[i];
        if (is_digit_ch(c)) {
            saw_digit = true;
            ++i;
        } else if (c == '.' && !saw_dot && saw_digit) {
            saw_dot = true;
            ++i;
        } else {
            break;
        }
    }
    if (!saw_digit) return false;
    if (i == t.size()) return true;

    // Optional common metric suffixes: ms, us, ns, s, B, KB, MB, GB, %
    std::string_view suffix = t.substr(i);
    return suffix == "ms" || suffix == "us" || suffix == "ns" || suffix == "s" ||
           suffix == "%" || suffix == "B" || suffix == "KB" || suffix == "MB" ||
           suffix == "GB" || suffix == "kb" || suffix == "mb" || suffix == "gb";
}

[[nodiscard]] inline bool is_ipv4(std::string_view t) noexcept {
    // Strip optional :port
    std::size_t colon = t.find(':');
    if (colon != std::string_view::npos) {
        std::string_view port = t.substr(colon + 1);
        if (port.empty()) return false;
        for (char c : port) {
            if (!is_digit_ch(c)) return false;
        }
        t = t.substr(0, colon);
    }
    int octets = 0;
    int val = 0;
    int digits = 0;
    for (std::size_t i = 0; i <= t.size(); ++i) {
        if (i == t.size() || t[i] == '.') {
            if (digits == 0 || val > 255) return false;
            ++octets;
            val = 0;
            digits = 0;
        } else if (is_digit_ch(t[i])) {
            val = val * 10 + (t[i] - '0');
            ++digits;
            if (digits > 3) return false;
        } else {
            return false;
        }
    }
    return octets == 4;
}

[[nodiscard]] inline bool is_uuid(std::string_view t) noexcept {
    // 8-4-4-4-12 = 36 chars
    if (t.size() != 36) return false;
    if (t[8] != '-' || t[13] != '-' || t[18] != '-' || t[23] != '-') return false;
    for (std::size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) continue;
        if (!is_hex_ch(t[i])) return false;
    }
    return true;
}

[[nodiscard]] inline bool is_hex_or_hash(std::string_view t) noexcept {
    if (t.size() >= 3 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X')) {
        for (std::size_t i = 2; i < t.size(); ++i) {
            if (!is_hex_ch(t[i])) return false;
        }
        return true;
    }
    if (t.size() >= 8) {
        bool has_digit = false;
        for (char c : t) {
            if (!is_hex_ch(c)) return false;
            if (is_digit_ch(c)) has_digit = true;
        }
        return has_digit;
    }
    return false;
}

[[nodiscard]] inline bool is_timestamp_like(std::string_view t) noexcept {
    if (t.size() >= 19 && t[4] == '-' && t[7] == '-' && (t[10] == 'T' || t[10] == 't') &&
        t[13] == ':' && t[16] == ':') {
        return true;
    }
    if (t.size() >= 8 && t[2] == ':' && t[5] == ':' && is_digit_ch(t[0]) && is_digit_ch(t[1])) {
        return true;
    }
    return false;
}

[[nodiscard]] inline bool is_dynamic_alnum_id(std::string_view t) noexcept {
    // Matches identifiers containing dynamic numeric/hex suffixes like:
    //   pod-7a, pod-2c, worker_04, req-9f1a, ip-10-0-1-2, i-0abc1234
    // Avoids masking route paths (/api/v1/checkout) or HTTP/1.1
    if (t.find('/') != std::string_view::npos) return false;
    bool has_sep = false;
    bool has_digit = false;
    for (char c : t) {
        if (c == '-' || c == '_') has_sep = true;
        if (is_digit_ch(c)) has_digit = true;
    }
    return has_sep && has_digit;
}

}  // namespace

std::string LogCluster::template_string() const {
    std::string out;
    for (std::size_t i = 0; i < template_tokens.size(); ++i) {
        if (i > 0) out.push_back(' ');
        out.append(template_tokens[i]);
    }
    return out;
}

DrainParser::DrainParser(DrainConfig config) : config_(config) {
    if (config_.depth < 2) {
        config_.depth = 2;
    }
    scratch_tokens_.reserve(64);
}

bool DrainParser::is_variable_token(std::string_view token, bool mask_alnum_ids) noexcept {
    if (token.empty() || token == kWildcard) return true;
    if (is_number_or_unit(token)) return true;
    if (is_ipv4(token)) return true;
    if (is_uuid(token)) return true;
    if (is_timestamp_like(token)) return true;
    if (is_hex_or_hash(token)) return true;
    if (mask_alnum_ids && is_dynamic_alnum_id(token)) return true;
    return false;
}

void DrainParser::tokenize_and_mask(std::string_view msg, std::vector<std::string>& out_tokens) const {
    out_tokens.clear();
    std::size_t i = 0;
    const std::size_t n = msg.size();

    while (i < n) {
        while (i < n && (msg[i] == ' ' || msg[i] == '\t')) {
            ++i;
        }
        if (i >= n) break;
        std::size_t j = i;
        while (j < n && msg[j] != ' ' && msg[j] != '\t') {
            ++j;
        }
        std::string_view tok = msg.substr(i, j - i);
        // Trim trailing punctuation like ',' or ';' for cleaner variable detection
        std::string_view core = tok;
        while (core.size() > 1 && (core.back() == ',' || core.back() == ';' || core.back() == '.')) {
            if (is_ipv4(core) || is_number_or_unit(core)) break;
            core.remove_suffix(1);
        }

        if (is_variable_token(core, config_.mask_alnum_ids)) {
            out_tokens.emplace_back(kWildcard);
        } else {
            out_tokens.emplace_back(tok);
        }
        i = j;
    }
}

DrainParser::Node* DrainParser::tree_search(const std::vector<std::string>& tokens) const {
    const std::size_t seq_len = tokens.size();
    auto root_it = length_roots_.find(seq_len);
    if (root_it == length_roots_.end()) {
        return nullptr;
    }
    Node* cur = root_it->second.get();
    if (seq_len == 0) {
        return cur;
    }

    // Drain tree traverses up to (depth - 2) leading tokens
    const std::size_t max_depth = std::min(config_.depth - 2, seq_len);
    for (std::size_t d = 0; d < max_depth; ++d) {
        const std::string& tok = tokens[d];
        auto it = cur->children.find(tok);
        if (it != cur->children.end()) {
            cur = it->second.get();
        } else {
            auto wild_it = cur->children.find(kWildcard);
            if (wild_it != cur->children.end()) {
                cur = wild_it->second.get();
            } else {
                return nullptr;
            }
        }
    }
    return cur;
}

void DrainParser::add_cluster_to_tree(LogCluster* cluster) {
    const std::size_t seq_len = cluster->template_tokens.size();
    auto& root_ptr = length_roots_[seq_len];
    if (!root_ptr) {
        root_ptr = std::make_unique<Node>();
    }
    Node* cur = root_ptr.get();

    const std::size_t max_depth = std::min(config_.depth - 2, seq_len);
    for (std::size_t d = 0; d < max_depth; ++d) {
        const std::string& tok = cluster->template_tokens[d];
        auto it = cur->children.find(tok);
        if (it != cur->children.end()) {
            cur = it->second.get();
        } else {
            // Check wildcard or max_children cap
            if (is_variable_token(tok, config_.mask_alnum_ids)) {
                auto& wild = cur->children[kWildcard];
                if (!wild) wild = std::make_unique<Node>();
                cur = wild.get();
            } else if (cur->children.size() < config_.max_children) {
                auto& child = cur->children[tok];
                child = std::make_unique<Node>();
                cur = child.get();
            } else {
                auto& wild = cur->children[kWildcard];
                if (!wild) wild = std::make_unique<Node>();
                cur = wild.get();
            }
        }
    }

    cur->leaf_clusters.push_back(cluster);
}

LogCluster* DrainParser::fast_match(const std::vector<LogCluster*>& candidates,
                                    const std::vector<std::string>& tokens) const noexcept {
    LogCluster* best = nullptr;
    double max_sim = -1.0;
    std::size_t best_params = 0;

    const std::size_t n = tokens.size();
    if (n == 0) {
        return candidates.empty() ? nullptr : candidates.front();
    }

    for (LogCluster* c : candidates) {
        if (c->template_tokens.size() != n) continue;
        std::size_t sim_tokens = 0;
        std::size_t num_params = 0;
        for (std::size_t i = 0; i < n; ++i) {
            if (c->template_tokens[i] == kWildcard) {
                ++num_params;
            } else if (c->template_tokens[i] == tokens[i]) {
                ++sim_tokens;
            }
        }
        const double sim = static_cast<double>(sim_tokens) / static_cast<double>(n);
        if (sim > max_sim || (sim == max_sim && num_params > best_params)) {
            max_sim = sim;
            best_params = num_params;
            best = c;
        }
    }

    if (best != nullptr && max_sim >= config_.sim_threshold) {
        return best;
    }
    return nullptr;
}

DrainMatchResult DrainParser::parse(const LogRecord& rec, std::string_view raw_line) {
    ++total_lines_;
    std::string_view target = rec.message.empty() ? raw_line : rec.message;
    tokenize_and_mask(target, scratch_tokens_);

    DrainMatchResult res;
    Node* leaf = tree_search(scratch_tokens_);
    LogCluster* matched = leaf ? fast_match(leaf->leaf_clusters, scratch_tokens_) : nullptr;

    if (matched != nullptr) {
        for (std::size_t i = 0; i < scratch_tokens_.size(); ++i) {
            if (matched->template_tokens[i] != scratch_tokens_[i]) {
                matched->template_tokens[i] = kWildcard;
            }
        }
        ++matched->count;
        if (rec.timestamp_sec > 0) {
            if (matched->first_seen_ts == 0 || rec.timestamp_sec < matched->first_seen_ts) {
                matched->first_seen_ts = rec.timestamp_sec;
            }
            if (rec.timestamp_sec > matched->last_seen_ts) {
                matched->last_seen_ts = rec.timestamp_sec;
            }
        }
        if (rec.is_error()) {
            matched->is_error_signature = true;
        }
        res.cluster_id = matched->id;
        return res;
    }

    // Create a new cluster if under optional cap
    if (config_.max_clusters > 0 && clusters_.size() >= config_.max_clusters && !clusters_.empty()) {
        res.cluster_id = clusters_.back()->id;
        ++clusters_.back()->count;
        return res;
    }

    auto cluster = std::make_unique<LogCluster>();
    cluster->id = next_cluster_id_++;
    cluster->template_tokens = scratch_tokens_;
    cluster->count = 1;
    cluster->first_seen_ts = rec.timestamp_sec;
    cluster->last_seen_ts = rec.timestamp_sec;
    cluster->is_error_signature =
        (rec.severity >= config_.signature_alert_min_severity) || (rec.http_status >= 500);
    cluster->first_severity = rec.severity;
    cluster->first_http_status = rec.http_status;
    cluster->first_service = std::string(rec.service);
    cluster->first_route = std::string(rec.route);
    cluster->sample_line = std::string(raw_line.substr(0, std::min<std::size_t>(raw_line.size(), 256)));

    LogCluster* raw_ptr = cluster.get();
    clusters_.push_back(std::move(cluster));
    add_cluster_to_tree(raw_ptr);

    res.cluster_id = raw_ptr->id;
    res.created_new_cluster = true;

    if (raw_ptr->is_error_signature) {
        res.triggered_new_error_signature = true;
        NewSignatureEvent evt;
        evt.cluster_id = raw_ptr->id;
        evt.timestamp_sec = rec.timestamp_sec;
        evt.severity = rec.severity;
        evt.http_status = rec.http_status;
        evt.service = std::string(rec.service);
        evt.route = std::string(rec.route);
        evt.template_str = raw_ptr->template_string();
        evt.sample_line = raw_ptr->sample_line;
        new_signatures_.push_back(std::move(evt));
    }

    return res;
}

DrainMatchResult DrainParser::parse_message(std::string_view message, Severity sev, std::int64_t ts) {
    LogRecord rec;
    rec.timestamp_sec = ts;
    rec.severity = sev;
    rec.message = message;
    return parse(rec, message);
}

std::vector<const LogCluster*> DrainParser::top_clusters(std::size_t limit) const {
    std::vector<const LogCluster*> out;
    out.reserve(clusters_.size());
    for (const auto& c : clusters_) {
        out.push_back(c.get());
    }
    std::sort(out.begin(), out.end(), [](const LogCluster* a, const LogCluster* b) {
        return a->count > b->count;
    });
    if (out.size() > limit) {
        out.resize(limit);
    }
    return out;
}

void DrainParser::merge_from(const DrainParser& other) {
    total_lines_ += other.total_lines_;
    for (const auto& oc : other.clusters_) {
        Node* leaf = tree_search(oc->template_tokens);
        LogCluster* matched = leaf ? fast_match(leaf->leaf_clusters, oc->template_tokens) : nullptr;
        if (matched != nullptr) {
            for (std::size_t i = 0; i < oc->template_tokens.size(); ++i) {
                if (matched->template_tokens[i] != oc->template_tokens[i]) {
                    matched->template_tokens[i] = kWildcard;
                }
            }
            matched->count += oc->count;
            if (oc->first_seen_ts > 0 && (matched->first_seen_ts == 0 || oc->first_seen_ts < matched->first_seen_ts)) {
                matched->first_seen_ts = oc->first_seen_ts;
            }
            if (oc->last_seen_ts > matched->last_seen_ts) {
                matched->last_seen_ts = oc->last_seen_ts;
            }
            if (oc->is_error_signature) {
                matched->is_error_signature = true;
            }
        } else {
            auto cloned = std::make_unique<LogCluster>(*oc);
            cloned->id = next_cluster_id_++;
            LogCluster* raw_ptr = cloned.get();
            clusters_.push_back(std::move(cloned));
            add_cluster_to_tree(raw_ptr);

            if (raw_ptr->is_error_signature) {
                NewSignatureEvent evt;
                evt.cluster_id = raw_ptr->id;
                evt.timestamp_sec = raw_ptr->first_seen_ts;
                evt.severity = raw_ptr->first_severity;
                evt.http_status = raw_ptr->first_http_status;
                evt.service = raw_ptr->first_service;
                evt.route = raw_ptr->first_route;
                evt.template_str = raw_ptr->template_string();
                evt.sample_line = raw_ptr->sample_line;
                new_signatures_.push_back(std::move(evt));
            }
        }
    }
}

}  // namespace log_engine
