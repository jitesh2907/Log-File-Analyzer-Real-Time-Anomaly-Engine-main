#include "log_engine/inverted_index.hpp"

#include "log_engine/drain.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>

namespace log_engine {

namespace {

[[nodiscard]] inline char to_lower_ascii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

[[nodiscard]] std::string normalize_term(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    const std::size_t colon = sv.find(':');
    if (colon != std::string_view::npos) {
        // Keep field prefix lowercased, preserve route case or normalize value case
        for (std::size_t i = 0; i <= colon; ++i) {
            out.push_back(to_lower_ascii(sv[i]));
        }
        std::string_view val = sv.substr(colon + 1);
        std::string_view field = sv.substr(0, colon);
        if (field == "route" || field == "path" || field == "uri") {
            out.append(val);
        } else {
            for (char c : val) out.push_back(to_lower_ascii(c));
        }
    } else {
        for (char c : sv) out.push_back(to_lower_ascii(c));
    }
    return out;
}

[[nodiscard]] inline bool is_pure_number_or_wildcard(std::string_view t) noexcept {
    if (t.empty() || t == "<*>") return true;
    bool all_digits = true;
    for (char c : t) {
        if (c < '0' || c > '9') {
            all_digits = false;
            break;
        }
    }
    return all_digits;
}

}  // namespace

InvertedIndex::InvertedIndex(InvertedIndexConfig config) : config_(config) {}

void InvertedIndex::add_posting(std::string_view term, std::uint32_t doc_id, bool is_structured_field) {
    if (term.empty()) return;

    std::string norm = normalize_term(term);
    auto it = postings_.find(norm);
    if (it == postings_.end()) {
        if (!is_structured_field) {
            if (budget_saturated_ || body_term_count_ >= config_.max_body_terms) {
                return;
            }
        }
        auto [ins_it, ok] = postings_.try_emplace(std::move(norm));
        is_structured_term_[ins_it->first] = is_structured_field;
        if (!is_structured_field) ++body_term_count_;
        ins_it->second.add(doc_id);
        approx_bytes_ += ins_it->first.size() + 64;
    } else {
        const std::size_t before = it->second.chunk_count();
        it->second.add(doc_id);
        const std::size_t after = it->second.chunk_count();
        approx_bytes_ += (after - before) * 64 + 2;
    }
}

void InvertedIndex::enforce_budget_if_needed() {
    if (config_.max_memory_bytes == 0 || approx_bytes_ <= config_.max_memory_bytes) {
        return;
    }
    optimize();
    if (approx_bytes_ <= config_.max_memory_bytes) {
        return;
    }

    // Evict unstructured body keyword postings first, preserving structured metadata postings
    for (auto it = postings_.begin(); it != postings_.end() && approx_bytes_ > config_.max_memory_bytes;) {
        auto st_it = is_structured_term_.find(it->first);
        const bool is_struct = (st_it != is_structured_term_.end() && st_it->second);
        if (!is_struct) {
            const std::size_t freed = it->first.size() + it->second.memory_bytes();
            approx_bytes_ = (approx_bytes_ > freed) ? (approx_bytes_ - freed) : 0;
            is_structured_term_.erase(it->first);
            it = postings_.erase(it);
            if (body_term_count_ > 0) --body_term_count_;
        } else {
            ++it;
        }
    }
    budget_saturated_ = true;
}

void InvertedIndex::add_document(std::uint32_t doc_id, const LogRecord& rec, std::string_view redacted_line) {
    ++doc_count_;

    if (rec.severity != Severity::Unknown) {
        std::string lv = "level:";
        lv.append(severity_to_string(rec.severity));
        add_posting(lv, doc_id, true);
    }
    if (!rec.service.empty()) {
        std::string sv = "service:";
        sv.append(rec.service);
        add_posting(sv, doc_id, true);
    }
    if (!rec.route.empty()) {
        std::string rt = "route:";
        rt.append(rec.route);
        add_posting(rt, doc_id, true);
    }
    if (rec.http_status > 0) {
        add_posting("status:" + std::to_string(rec.http_status), doc_id, true);
    }

    // Scan kv tags (region=..., az=..., env=..., trace_id=...) and body keywords
    std::size_t i = 0;
    const std::size_t n = redacted_line.size();
    while (i < n) {
        while (i < n && (redacted_line[i] == ' ' || redacted_line[i] == '\t')) ++i;
        if (i >= n) break;
        std::size_t j = i;
        while (j < n && redacted_line[j] != ' ' && redacted_line[j] != '\t') ++j;
        std::string_view tok = redacted_line.substr(i, j - i);
        i = j;

        const std::size_t eq = tok.find('=');
        if (eq != std::string_view::npos && eq > 0 && eq + 1 < tok.size()) {
            std::string_view k = tok.substr(0, eq);
            std::string_view v = tok.substr(eq + 1);
            if (k == "region" || k == "env" || k == "az" || k == "pod") {
                std::string kv;
                kv.reserve(k.size() + 1 + v.size());
                kv.append(k);
                kv.push_back(':');
                kv.append(v);
                add_posting(kv, doc_id, true);
                continue;
            }
        }

        if (config_.index_body_keywords && !budget_saturated_) {
            // Trim simple punctuation and wrapping parens
            while (!tok.empty() && (tok.back() == ',' || tok.back() == ';' || tok.back() == '.' || tok.back() == ')')) {
                tok.remove_suffix(1);
            }
            while (!tok.empty() && tok.front() == '(') {
                tok.remove_prefix(1);
            }
            if (tok.size() >= 2 && tok.size() <= 40 && !is_pure_number_or_wildcard(tok) &&
                tok.find('=') == std::string_view::npos &&
                tok.find(':') == std::string_view::npos &&
                !DrainParser::is_variable_token(tok, true)) {
                add_posting(tok, doc_id, false);
            }
        }
    }

    if ((doc_count_ & 4095U) == 0) {
        enforce_budget_if_needed();
    }
}

void InvertedIndex::optimize() {
    std::size_t exact = 0;
    for (auto& [term, bm] : postings_) {
        bm.run_optimize();
        exact += term.size() + bm.memory_bytes();
    }
    approx_bytes_ = exact;
}

std::size_t InvertedIndex::exact_bitmap_memory_bytes() const noexcept {
    std::size_t total = 0;
    for (const auto& [term, bm] : postings_) {
        total += term.size() + bm.memory_bytes();
    }
    return total;
}

const RoaringBitmap* InvertedIndex::lookup_term(std::string_view term) const {
    std::string norm = normalize_term(term);
    auto it = postings_.find(norm);
    return it == postings_.end() ? nullptr : &it->second;
}

IndexQueryResult InvertedIndex::query(std::string_view query_str, std::size_t limit) const {
    const auto t0 = std::chrono::steady_clock::now();

    // Tokenize into terms and AND/OR operators (left-to-right with AND binding tighter than OR)
    std::vector<std::string_view> tokens;
    std::size_t i = 0;
    while (i < query_str.size()) {
        while (i < query_str.size() && (query_str[i] == ' ' || query_str[i] == '\t')) ++i;
        if (i >= query_str.size()) break;
        std::size_t j = i;
        while (j < query_str.size() && query_str[j] != ' ' && query_str[j] != '\t') ++j;
        tokens.push_back(query_str.substr(i, j - i));
        i = j;
    }

    IndexQueryResult res;
    if (tokens.empty()) {
        res.elapsed_micros =
            std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        return res;
    }

    auto lookup = [&](std::string_view term) -> RoaringBitmap {
        std::string norm = normalize_term(term);
        auto it = postings_.find(norm);
        if (it == postings_.end()) return RoaringBitmap{};
        return it->second;
    };

    // Split by OR into AND-clauses
    std::vector<RoaringBitmap> or_clauses;
    RoaringBitmap cur_and;
    bool has_cur_and = false;

    for (std::size_t idx = 0; idx < tokens.size(); ++idx) {
        std::string_view tok = tokens[idx];
        if (tok == "AND" || tok == "and" || tok == "&&") {
            continue;
        }
        if (tok == "OR" || tok == "or" || tok == "||") {
            if (has_cur_and) {
                or_clauses.push_back(std::move(cur_and));
                cur_and = RoaringBitmap{};
                has_cur_and = false;
            }
            continue;
        }
        RoaringBitmap bm = lookup(tok);
        if (!has_cur_and) {
            cur_and = std::move(bm);
            has_cur_and = true;
        } else {
            cur_and = cur_and & bm;
        }
    }
    if (has_cur_and) {
        or_clauses.push_back(std::move(cur_and));
    }

    RoaringBitmap final_bm;
    if (!or_clauses.empty()) {
        final_bm = std::move(or_clauses[0]);
        for (std::size_t k = 1; k < or_clauses.size(); ++k) {
            final_bm = final_bm | or_clauses[k];
        }
    }

    res.total_matches = final_bm.cardinality();
    res.doc_ids = final_bm.to_vector(limit);
    res.elapsed_micros =
        std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    return res;
}

void InvertedIndex::merge_from(const InvertedIndex& other) {
    doc_count_ += other.doc_count_;
    for (const auto& [term, obm] : other.postings_) {
        auto it = postings_.find(term);
        if (it == postings_.end()) {
            postings_.emplace(term, obm);
            auto st = other.is_structured_term_.find(term);
            is_structured_term_[term] = (st != other.is_structured_term_.end() && st->second);
        } else {
            it->second = it->second | obm;
        }
    }
    optimize();
    enforce_budget_if_needed();
}

}  // namespace log_engine
