#include "log_engine/pii_redactor.hpp"

#include <algorithm>
#include <cstdio>
#include <queue>

namespace log_engine {

namespace {

[[nodiscard]] inline bool is_digit_ch(char c) noexcept {
    return c >= '0' && c <= '9';
}

[[nodiscard]] inline bool is_alnum_ch(char c) noexcept {
    return is_digit_ch(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

[[nodiscard]] inline bool is_token_char(char c) noexcept {
    return is_alnum_ch(c) || c == '_' || c == '-' || c == '.' || c == '+' || c == '/' || c == '=';
}

[[nodiscard]] inline bool is_b64url_char(char c) noexcept {
    return is_alnum_ch(c) || c == '_' || c == '-';
}

[[nodiscard]] inline bool is_email_local_char(char c) noexcept {
    return is_alnum_ch(c) || c == '.' || c == '_' || c == '-' || c == '+';
}

[[nodiscard]] inline bool is_email_domain_char(char c) noexcept {
    return is_alnum_ch(c) || c == '.' || c == '-';
}

[[nodiscard]] inline std::uint64_t fnv1a_64(std::string_view s) noexcept {
    std::uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= c;
        h *= 1099511628211ULL;
    }
    return h;
}

[[nodiscard]] inline std::string format_hash_tag(const char* prefix, std::string_view val) {
    char buf[32];
    const std::uint32_t h32 = static_cast<std::uint32_t>(fnv1a_64(val) & 0xFFFFFFFFULL);
    const int n = std::snprintf(buf, sizeof(buf), "%s%08x", prefix, h32);
    return std::string(buf, static_cast<std::size_t>(n));
}

struct ReplacementSpan {
    std::size_t start = 0;
    std::size_t end = 0;
    std::string replacement;
    int kind = 0;  // 1=api, 2=jwt/bearer, 3=cc, 4=email, 5=ip, 6=kv
};

}  // namespace

AhoCorasick::AhoCorasick() {
    nodes_.emplace_back();
}

void AhoCorasick::add_pattern(std::string_view pattern, int pattern_id) {
    int cur = 0;
    for (unsigned char c : pattern) {
        if (nodes_[cur].next[c] == -1) {
            nodes_[cur].next[c] = static_cast<int>(nodes_.size());
            nodes_.emplace_back();
        }
        cur = nodes_[cur].next[c];
    }
    nodes_[cur].pattern_id = pattern_id;
    nodes_[cur].pattern_len = pattern.size();
    built_ = false;
}

void AhoCorasick::build() {
    std::queue<int> q;
    for (int c = 0; c < 256; ++c) {
        if (nodes_[0].next[c] != -1) {
            nodes_[nodes_[0].next[c]].fail = 0;
            q.push(nodes_[0].next[c]);
        } else {
            nodes_[0].next[c] = 0;
        }
    }

    while (!q.empty()) {
        const int u = q.front();
        q.pop();
        for (int c = 0; c < 256; ++c) {
            const int v = nodes_[u].next[c];
            if (v != -1) {
                int f = nodes_[u].fail;
                nodes_[v].fail = nodes_[f].next[c];
                q.push(v);
            } else {
                nodes_[u].next[c] = nodes_[nodes_[u].fail].next[c];
            }
        }
    }
    built_ = true;
}

void AhoCorasick::find_all(std::string_view text, std::vector<Match>& out) const {
    out.clear();
    if (!built_) return;
    int cur = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        cur = nodes_[cur].next[static_cast<unsigned char>(text[i])];
        if (nodes_[cur].pattern_id != -1) {
            const std::size_t plen = nodes_[cur].pattern_len;
            out.push_back(Match{i + 1 - plen, i + 1, nodes_[cur].pattern_id});
        }
    }
}

PiiRedactor::PiiRedactor(RedactionConfig config) : config_(config) {
    if (config_.redact_api_keys) {
        ac_.add_pattern("sk-live-", kPatSkLive);
        ac_.add_pattern("sk_live_", kPatSkLiveUs);
        ac_.add_pattern("sk-test-", kPatSkTest);
        ac_.add_pattern("sk_test_", kPatSkTest);
        ac_.add_pattern("pk_live_", kPatSkLiveUs);
        ac_.add_pattern("AKIA", kPatAwsKey);
        ac_.add_pattern("ASIA", kPatAwsKey);
        ac_.add_pattern("ghp_", kPatGhp);
        ac_.add_pattern("gho_", kPatGhp);
        ac_.add_pattern("xoxb-", kPatSlack);
        ac_.add_pattern("xoxp-", kPatSlack);
        ac_.add_pattern("AIza", kPatAwsKey);
    }
    if (config_.redact_jwt_and_bearer) {
        ac_.add_pattern("Bearer ", kPatBearer);
        ac_.add_pattern("bearer ", kPatBearer);
        ac_.add_pattern("eyJ", kPatJwt);
    }
    if (config_.redact_kv_secrets) {
        ac_.add_pattern("password=", kPatKvSecret);
        ac_.add_pattern("passwd=", kPatKvSecret);
        ac_.add_pattern("secret=", kPatKvSecret);
        ac_.add_pattern("api_key=", kPatKvSecret);
        ac_.add_pattern("apikey=", kPatKvSecret);
        ac_.add_pattern("token=", kPatKvSecret);
    }
    ac_.build();
}

bool PiiRedactor::luhn_valid(std::string_view digits) noexcept {
    if (digits.size() < 13 || digits.size() > 19) return false;
    int sum = 0;
    bool alt = false;
    for (std::size_t i = digits.size(); i > 0; --i) {
        const char c = digits[i - 1];
        if (!is_digit_ch(c)) return false;
        int d = c - '0';
        if (alt) {
            d *= 2;
            if (d > 9) d -= 9;
        }
        sum += d;
        alt = !alt;
    }
    return (sum % 10) == 0;
}

bool PiiRedactor::redact(std::string_view line, std::string& out_redacted, RedactionStats* stats) const {
    if (stats) ++stats->lines_scanned;
    if (line.empty()) return false;

    // Fast path check: scan once for '@' or '.' or digit counts, and run Aho-Corasick
    std::vector<AhoCorasick::Match> ac_matches;
    ac_.find_all(line, ac_matches);

    bool has_at = false;
    bool has_dot = false;
    std::size_t digit_count = 0;
    for (char c : line) {
        if (c == '@') has_at = true;
        else if (c == '.') has_dot = true;
        else if (is_digit_ch(c)) ++digit_count;
    }

    if (ac_matches.empty() && !has_at && !has_dot && digit_count < 13) {
        return false;
    }

    std::vector<ReplacementSpan> spans;
    spans.reserve(ac_matches.size() + 4);

    // 1. Process Aho-Corasick hits (API keys, JWTs, Bearer, KV secrets)
    for (const auto& m : ac_matches) {
        if (m.pattern_id == kPatSkLive || m.pattern_id == kPatSkLiveUs ||
            m.pattern_id == kPatSkTest || m.pattern_id == kPatAwsKey ||
            m.pattern_id == kPatGhp || m.pattern_id == kPatSlack) {
            if (m.start > 0 && is_alnum_ch(line[m.start - 1])) continue;
            std::size_t end = m.end;
            while (end < line.size() && (is_alnum_ch(line[end]) || line[end] == '_' || line[end] == '-')) {
                ++end;
            }
            if (end - m.end >= 8) {
                std::string rep(line.substr(m.start, m.end - m.start));
                rep.append("***");
                spans.push_back(ReplacementSpan{m.start, end, std::move(rep), 1});
            }
        } else if (m.pattern_id == kPatBearer) {
            std::size_t end = m.end;
            while (end < line.size() && is_token_char(line[end])) {
                ++end;
            }
            if (end > m.end) {
                spans.push_back(ReplacementSpan{m.start, end, "Bearer ***", 2});
            }
        } else if (m.pattern_id == kPatJwt) {
            if (m.start > 0 && is_b64url_char(line[m.start - 1])) continue;
            // Verify JWT structure: header.payload.signature (2 dots, base64url segments)
            std::size_t pos = m.start;
            int dots = 0;
            std::size_t seg_len = 0;
            bool valid_jwt = true;
            while (pos < line.size()) {
                const char c = line[pos];
                if (c == '.') {
                    if (seg_len < 4) { valid_jwt = false; break; }
                    ++dots;
                    seg_len = 0;
                } else if (is_b64url_char(c)) {
                    ++seg_len;
                } else {
                    break;
                }
                ++pos;
            }
            if (valid_jwt && dots == 2 && seg_len >= 4) {
                spans.push_back(ReplacementSpan{m.start, pos, "eyJ***[REDACTED:JWT]", 2});
            }
        } else if (m.pattern_id == kPatKvSecret) {
            if (m.start > 0 && is_alnum_ch(line[m.start - 1])) continue;
            std::size_t end = m.end;
            while (end < line.size() && line[end] != ' ' && line[end] != '\t' &&
                   line[end] != '&' && line[end] != ',' && line[end] != ';') {
                ++end;
            }
            if (end > m.end) {
                std::string rep(line.substr(m.start, m.end - m.start));
                rep.append("***");
                spans.push_back(ReplacementSpan{m.start, end, std::move(rep), 6});
            }
        }
    }

    // 2. Credit Card DFA + Luhn validation
    if (config_.redact_credit_cards && digit_count >= 13) {
        std::string digits_buf;
        digits_buf.reserve(20);
        for (std::size_t i = 0; i < line.size(); ++i) {
            if (!is_digit_ch(line[i])) continue;
            if (i > 0 && (is_alnum_ch(line[i - 1]) || line[i - 1] == '.')) continue;

            digits_buf.clear();
            std::size_t j = i;
            std::size_t last_digit_end = i;
            while (j < line.size() && digits_buf.size() <= 19) {
                if (is_digit_ch(line[j])) {
                    digits_buf.push_back(line[j]);
                    last_digit_end = j + 1;
                    ++j;
                } else if ((line[j] == '-' || line[j] == ' ') &&
                           j + 1 < line.size() && is_digit_ch(line[j + 1])) {
                    ++j;
                } else {
                    break;
                }
            }
            const bool trailing_clean =
                (last_digit_end == line.size()) ||
                (!is_alnum_ch(line[last_digit_end]) && line[last_digit_end] != '.');
            if (trailing_clean && luhn_valid(digits_buf)) {
                spans.push_back(ReplacementSpan{i, last_digit_end, "[REDACTED:CC]", 3});
                i = last_digit_end;
            } else {
                // Skip past contiguous digits
                while (i + 1 < line.size() && is_digit_ch(line[i + 1])) ++i;
            }
        }
    }

    // 3. Email DFA scanner around '@'
    if (config_.hash_emails && has_at) {
        for (std::size_t i = 0; i < line.size(); ++i) {
            if (line[i] != '@') continue;
            std::size_t l = i;
            while (l > 0 && is_email_local_char(line[l - 1])) --l;
            std::size_t r = i + 1;
            bool saw_domain_dot = false;
            while (r < line.size() && is_email_domain_char(line[r])) {
                if (line[r] == '.') saw_domain_dot = true;
                ++r;
            }
            if (l < i && r > i + 3 && saw_domain_dot && line[r - 1] != '.') {
                std::string_view email = line.substr(l, r - l);
                spans.push_back(ReplacementSpan{l, r, format_hash_tag("email:", email), 4});
                i = r;
            }
        }
    }

    // 4. IPv4 DFA scanner
    if (config_.hash_ips && has_dot && digit_count >= 4) {
        for (std::size_t i = 0; i < line.size(); ++i) {
            if (!is_digit_ch(line[i])) continue;
            if (i > 0 && (is_alnum_ch(line[i - 1]) || line[i - 1] == '.')) continue;

            std::size_t pos = i;
            int octets = 0;
            bool ok = true;
            for (; octets < 4; ++octets) {
                if (pos >= line.size() || !is_digit_ch(line[pos])) { ok = false; break; }
                int val = 0;
                int dlen = 0;
                while (pos < line.size() && is_digit_ch(line[pos])) {
                    val = val * 10 + (line[pos] - '0');
                    ++dlen;
                    ++pos;
                    if (dlen > 3) { ok = false; break; }
                }
                if (!ok || val > 255) { ok = false; break; }
                if (octets < 3) {
                    if (pos >= line.size() || line[pos] != '.') { ok = false; break; }
                    ++pos;
                }
            }
            if (ok && octets == 4) {
                const bool trailing_clean =
                    (pos == line.size()) || (!is_alnum_ch(line[pos]) && line[pos] != '.');
                if (trailing_clean) {
                    std::string_view ip = line.substr(i, pos - i);
                    spans.push_back(ReplacementSpan{i, pos, format_hash_tag("ip:", ip), 5});
                    i = pos;
                    continue;
                }
            }
            while (i + 1 < line.size() && is_digit_ch(line[i + 1])) ++i;
        }
    }

    if (spans.empty()) {
        return false;
    }

    // Sort by start ascending, preferring longer match on overlap
    std::sort(spans.begin(), spans.end(), [](const ReplacementSpan& a, const ReplacementSpan& b) {
        if (a.start != b.start) return a.start < b.start;
        return (a.end - a.start) > (b.end - b.start);
    });

    out_redacted.clear();
    out_redacted.reserve(line.size() + 32);
    std::size_t cursor = 0;
    for (const auto& sp : spans) {
        if (sp.start < cursor) continue;  // skip overlapping lower-priority match
        out_redacted.append(line.substr(cursor, sp.start - cursor));
        out_redacted.append(sp.replacement);
        cursor = sp.end;

        if (stats) {
            switch (sp.kind) {
                case 1: ++stats->api_keys_masked; break;
                case 2: ++stats->jwt_bearer_masked; break;
                case 3: ++stats->credit_cards_masked; break;
                case 4: ++stats->emails_hashed; break;
                case 5: ++stats->ips_hashed; break;
                case 6: ++stats->kv_secrets_masked; break;
                default: break;
            }
        }
    }
    out_redacted.append(line.substr(cursor));
    if (stats) ++stats->lines_modified;
    return true;
}

std::string PiiRedactor::redact_copy(std::string_view line, RedactionStats* stats) const {
    std::string out;
    if (redact(line, out, stats)) {
        return out;
    }
    return std::string(line);
}

}  // namespace log_engine
