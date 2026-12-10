#include "log_engine/pipe_query.hpp"

#include "log_engine/log_record.hpp"
#include "log_engine/mapped_file.hpp"
#include "log_engine/simd_scanner.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <stdexcept>
#include <unordered_map>

namespace log_engine {

namespace {

enum class FilterOp { Term, And, Or };

struct FilterNode {
    FilterOp op = FilterOp::Term;
    std::string term;
    std::unique_ptr<FilterNode> left;
    std::unique_ptr<FilterNode> right;
};

class FilterParser {
public:
    explicit FilterParser(std::string_view src) : tokens_(tokenize(src)) {}

    std::unique_ptr<FilterNode> parse() {
        if (tokens_.empty()) return nullptr;
        auto node = parse_or();
        if (pos_ < tokens_.size()) {
            throw std::runtime_error("Unexpected token in filter: " + tokens_[pos_]);
        }
        return node;
    }

private:
    static std::vector<std::string> tokenize(std::string_view s) {
        std::vector<std::string> out;
        std::size_t i = 0;
        while (i < s.size()) {
            while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
            if (i >= s.size()) break;
            if (s[i] == '(' || s[i] == ')') {
                out.emplace_back(1, s[i]);
                ++i;
            } else {
                std::size_t j = i;
                while (j < s.size() && !std::isspace(static_cast<unsigned char>(s[j])) &&
                       s[j] != '(' && s[j] != ')') {
                    ++j;
                }
                out.emplace_back(s.substr(i, j - i));
                i = j;
            }
        }
        return out;
    }

    static bool is_or(const std::string& t) {
        return t == "OR" || t == "or" || t == "||";
    }
    static bool is_and(const std::string& t) {
        return t == "AND" || t == "and" || t == "&&";
    }

    std::unique_ptr<FilterNode> parse_or() {
        auto lhs = parse_and();
        while (pos_ < tokens_.size() && is_or(tokens_[pos_])) {
            ++pos_;
            auto rhs = parse_and();
            auto n = std::make_unique<FilterNode>();
            n->op = FilterOp::Or;
            n->left = std::move(lhs);
            n->right = std::move(rhs);
            lhs = std::move(n);
        }
        return lhs;
    }

    std::unique_ptr<FilterNode> parse_and() {
        auto lhs = parse_primary();
        while (pos_ < tokens_.size() && !is_or(tokens_[pos_]) && tokens_[pos_] != ")") {
            if (is_and(tokens_[pos_])) {
                ++pos_;
            }
            auto rhs = parse_primary();
            auto n = std::make_unique<FilterNode>();
            n->op = FilterOp::And;
            n->left = std::move(lhs);
            n->right = std::move(rhs);
            lhs = std::move(n);
        }
        return lhs;
    }

    std::unique_ptr<FilterNode> parse_primary() {
        if (pos_ >= tokens_.size()) {
            throw std::runtime_error("Unexpected end of filter expression");
        }
        if (tokens_[pos_] == "(") {
            ++pos_;
            auto inner = parse_or();
            if (pos_ >= tokens_.size() || tokens_[pos_] != ")") {
                throw std::runtime_error("Missing closing ')' in filter");
            }
            ++pos_;
            return inner;
        }
        if (is_or(tokens_[pos_]) || is_and(tokens_[pos_]) || tokens_[pos_] == ")") {
            throw std::runtime_error("Unexpected operator: " + tokens_[pos_]);
        }
        auto n = std::make_unique<FilterNode>();
        n->op = FilterOp::Term;
        std::string term = tokens_[pos_++];
        if (term.starts_with("endpoint:")) {
            term = "route:" + term.substr(9);
        }
        n->term = std::move(term);
        return n;
    }

    std::vector<std::string> tokens_;
    std::size_t pos_ = 0;
};

RoaringBitmap eval_filter(const FilterNode* node, const InvertedIndex& index) {
    if (!node) return RoaringBitmap{};
    switch (node->op) {
        case FilterOp::Term: {
            const RoaringBitmap* bm = index.lookup_term(node->term);
            return bm ? *bm : RoaringBitmap{};
        }
        case FilterOp::And:
            return eval_filter(node->left.get(), index) & eval_filter(node->right.get(), index);
        case FilterOp::Or:
            return eval_filter(node->left.get(), index) | eval_filter(node->right.get(), index);
    }
    return RoaringBitmap{};
}

// Fast deterministic named-capture extractor for patterns like `err_code=(?P<code>\w+)`
struct ExtractPattern {
    struct Segment {
        std::string literal_prefix;
        std::string capture_name;
        std::string capture_kind;  // \w+, \d+, \S+, or custom
        char stop_char = '\0';
    };
    std::vector<Segment> segments;
    std::string trailing_literal;

    static ExtractPattern compile(std::string_view pat) {
        ExtractPattern out;
        std::size_t pos = 0;
        while (pos < pat.size()) {
            const std::size_t cap_start = pat.find("(?P<", pos);
            if (cap_start == std::string_view::npos) {
                out.trailing_literal = std::string(pat.substr(pos));
                break;
            }
            Segment seg;
            seg.literal_prefix = std::string(pat.substr(pos, cap_start - pos));
            const std::size_t name_end = pat.find('>', cap_start + 4);
            if (name_end == std::string_view::npos) {
                throw std::runtime_error("Invalid capture group in extract pattern");
            }
            seg.capture_name = std::string(pat.substr(cap_start + 4, name_end - (cap_start + 4)));
            const std::size_t cap_end = pat.find(')', name_end + 1);
            if (cap_end == std::string_view::npos) {
                throw std::runtime_error("Unclosed capture group in extract pattern");
            }
            seg.capture_kind = std::string(pat.substr(name_end + 1, cap_end - (name_end + 1)));
            if (cap_end + 1 < pat.size()) {
                seg.stop_char = pat[cap_end + 1];
            }
            out.segments.push_back(std::move(seg));
            pos = cap_end + 1;
        }
        return out;
    }

    static bool is_word_ch(char c) noexcept {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '_';
    }
    static bool is_digit_ch(char c) noexcept { return c >= '0' && c <= '9'; }

    bool match(std::string_view line,
               std::unordered_map<std::string, std::string>& extracted) const {
        std::size_t pos = 0;
        for (const auto& seg : segments) {
            if (!seg.literal_prefix.empty()) {
                const std::size_t found = line.find(seg.literal_prefix, pos);
                if (found == std::string_view::npos) return false;
                pos = found + seg.literal_prefix.size();
            }
            const std::size_t val_start = pos;
            if (seg.capture_kind == "\\w+") {
                while (pos < line.size() && is_word_ch(line[pos])) ++pos;
            } else if (seg.capture_kind == "\\d+") {
                while (pos < line.size() && is_digit_ch(line[pos])) ++pos;
            } else {
                while (pos < line.size() && !std::isspace(static_cast<unsigned char>(line[pos])) &&
                       (seg.stop_char == '\0' || line[pos] != seg.stop_char)) {
                    ++pos;
                }
            }
            if (pos == val_start) return false;
            extracted[seg.capture_name] = std::string(line.substr(val_start, pos - val_start));
        }
        if (!trailing_literal.empty()) {
            return line.find(trailing_literal, pos) != std::string_view::npos;
        }
        return true;
    }
};

enum class StageKind { Extract, Where, Top, Count, PercentileAgg };

struct PipeStage {
    StageKind kind = StageKind::Count;
    ExtractPattern extract_pat;

    // where
    std::string where_field;
    std::string where_op;
    std::string where_val;

    // top / count / agg
    std::size_t top_n = 10;
    std::string target_field;
    std::string by_field;
    std::string agg_func;  // p50, p95, p99, p999, avg, min, max
    double percentile = 99.0;
};

std::string strip_quotes(std::string_view s) {
    if (s.size() >= 2 &&
        ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        return std::string(s.substr(1, s.size() - 2));
    }
    return std::string(s);
}

std::vector<std::string> split_stage_tokens(std::string_view s) {
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
        if (i >= s.size()) break;
        if (s[i] == '"' || s[i] == '\'') {
            const char q = s[i++];
            const std::size_t start = i;
            while (i < s.size() && s[i] != q) ++i;
            out.emplace_back(s.substr(start, i - start));
            if (i < s.size() && s[i] == q) ++i;
        } else {
            const std::size_t start = i;
            while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i]))) ++i;
            out.emplace_back(s.substr(start, i - start));
        }
    }
    return out;
}

PipeStage parse_pipe_stage(std::string_view raw) {
    const auto toks = split_stage_tokens(raw);
    if (toks.empty()) throw std::runtime_error("Empty pipe stage");

    PipeStage st;
    const std::string& cmd = toks[0];
    if (cmd == "extract") {
        if (toks.size() < 2) throw std::runtime_error("extract requires a pattern");
        st.kind = StageKind::Extract;
        st.extract_pat = ExtractPattern::compile(toks[1]);
        return st;
    }
    if (cmd == "where") {
        if (toks.size() < 4) throw std::runtime_error("where syntax: where <field> <op> <value>");
        st.kind = StageKind::Where;
        st.where_field = toks[1];
        st.where_op = toks[2];
        st.where_val = strip_quotes(toks[3]);
        return st;
    }
    if (cmd == "top") {
        if (toks.size() < 3) throw std::runtime_error("top syntax: top <N> <field>");
        st.kind = StageKind::Top;
        st.top_n = static_cast<std::size_t>(std::stoull(toks[1]));
        st.target_field = toks[2];
        return st;
    }
    if (cmd == "count") {
        st.kind = StageKind::Count;
        if (toks.size() >= 3 && toks[1] == "by") {
            st.by_field = toks[2];
        }
        return st;
    }

    // Check agg(field) [by group_field]
    const std::size_t lp = cmd.find('(');
    const std::size_t rp = cmd.find(')');
    if (lp != std::string::npos && rp != std::string::npos && rp > lp + 1) {
        st.kind = StageKind::PercentileAgg;
        st.agg_func = cmd.substr(0, lp);
        st.target_field = cmd.substr(lp + 1, rp - lp - 1);
        if (st.agg_func == "p50") st.percentile = 50.0;
        else if (st.agg_func == "p95") st.percentile = 95.0;
        else if (st.agg_func == "p99") st.percentile = 99.0;
        else if (st.agg_func == "p999" || st.agg_func == "p99.9") st.percentile = 99.9;
        if (toks.size() >= 3 && toks[1] == "by") {
            st.by_field = toks[2];
        }
        return st;
    }

    throw std::runtime_error("Unknown pipe command: " + cmd);
}

std::string lookup_field_value(std::string_view field,
                               const LogRecord& rec,
                               std::string_view line,
                               const std::unordered_map<std::string, std::string>& extracted) {
    auto eit = extracted.find(std::string(field));
    if (eit != extracted.end()) return eit->second;

    if (field == "service" || field == "svc") return std::string(rec.service);
    if (field == "route" || field == "endpoint") return std::string(rec.route);
    if (field == "region") return std::string(rec.region);
    if (field == "host" || field == "node") return std::string(rec.host);
    if (field == "version" || field == "ver") return std::string(rec.version);
    if (field == "level" || field == "severity") return severity_to_string(rec.severity);
    if (field == "status" || field == "http_status") return std::to_string(rec.http_status);
    if (field == "trace_id") return std::string(rec.trace_id);
    if (field == "source_ip") return std::string(rec.source_ip);
    if (field == "user_id") return std::string(rec.user_id);
    if (field == "latency_ms" || field == "duration_ms" || field == "duration") {
        return rec.latency_ms >= 0.0 ? std::to_string(rec.latency_ms) : "";
    }
    if (field == "bytes_out") return std::to_string(rec.bytes_out);

    // Fallback: scan `field=<val>` anywhere in line
    std::string needle(field);
    needle.push_back('=');
    const std::size_t pos = line.find(needle);
    if (pos != std::string_view::npos) {
        const std::size_t vs = pos + needle.size();
        std::size_t ve = vs;
        while (ve < line.size() && !std::isspace(static_cast<unsigned char>(line[ve]))) ++ve;
        return std::string(line.substr(vs, ve - vs));
    }
    return "";
}

bool eval_where(const PipeStage& st,
                const LogRecord& rec,
                std::string_view line,
                const std::unordered_map<std::string, std::string>& extracted) {
    const std::string lhs = lookup_field_value(st.where_field, rec, line, extracted);
    if (lhs.empty()) return false;

    if (st.where_op == "contains") {
        return lhs.find(st.where_val) != std::string::npos;
    }
    if (st.where_op == "==" || st.where_op == "=") {
        return lhs == st.where_val;
    }
    if (st.where_op == "!=") {
        return lhs != st.where_val;
    }

    char* e1 = nullptr;
    char* e2 = nullptr;
    const double d1 = std::strtod(lhs.c_str(), &e1);
    const double d2 = std::strtod(st.where_val.c_str(), &e2);
    if (e1 != lhs.c_str() && e2 != st.where_val.c_str()) {
        if (st.where_op == ">") return d1 > d2;
        if (st.where_op == ">=") return d1 >= d2;
        if (st.where_op == "<") return d1 < d2;
        if (st.where_op == "<=") return d1 <= d2;
    }
    if (st.where_op == ">") return lhs > st.where_val;
    if (st.where_op == ">=") return lhs >= st.where_val;
    if (st.where_op == "<") return lhs < st.where_val;
    if (st.where_op == "<=") return lhs <= st.where_val;
    return false;
}

}  // namespace

PipeQueryResult PipeQueryEngine::execute(std::string_view query_str,
                                         const InvertedIndex& index,
                                         const std::string& log_file_path,
                                         std::size_t sample_limit) {
    return execute_with_scanner(
        query_str, index,
        [&](const RoaringBitmap& bm,
            const std::function<void(std::uint32_t, std::string_view)>& on_doc) {
            if (bm.empty() || log_file_path.empty()) return;
            MappedFile mf;
            mf.open(log_file_path);
            SimdLineCursor cursor(mf.view());
            PiiRedactor redactor;
            std::string scratch_redacted;

            std::vector<std::uint32_t> target_ids = bm.to_vector(0);
            std::size_t idx = 0;
            std::uint32_t doc_id = 0;
            std::string_view line;
            while (idx < target_ids.size() && cursor.next(line)) {
                if (line.empty()) continue;
                if (doc_id == target_ids[idx]) {
                    std::string_view safe = line;
                    if (redactor.redact(line, scratch_redacted)) safe = scratch_redacted;
                    on_doc(doc_id, safe);
                    ++idx;
                }
                ++doc_id;
            }
        },
        sample_limit);
}

PipeQueryResult PipeQueryEngine::execute_with_scanner(
    std::string_view query_str,
    const InvertedIndex& index,
    const std::function<void(const RoaringBitmap&,
                             const std::function<void(std::uint32_t, std::string_view)>&)>& scan_fn,
    std::size_t sample_limit) {
    const auto t0 = std::chrono::steady_clock::now();
    PipeQueryResult res;

    try {
        // Split query by '|' outside quotes
        std::vector<std::string_view> parts;
        bool in_quote = false;
        char qchar = '\0';
        std::size_t seg_start = 0;
        for (std::size_t i = 0; i < query_str.size(); ++i) {
            const char c = query_str[i];
            if ((c == '"' || c == '\'') && (!in_quote || qchar == c)) {
                in_quote = !in_quote;
                qchar = c;
            } else if (c == '|' && !in_quote) {
                parts.push_back(query_str.substr(seg_start, i - seg_start));
                seg_start = i + 1;
            }
        }
        parts.push_back(query_str.substr(seg_start));

        FilterParser fparser(parts[0]);
        auto filter_ast = fparser.parse();
        RoaringBitmap bm = eval_filter(filter_ast.get(), index);
        res.bitmap_matches = bm.cardinality();

        std::vector<PipeStage> stages;
        for (std::size_t p = 1; p < parts.size(); ++p) {
            stages.push_back(parse_pipe_stage(parts[p]));
        }

        const PipeStage* terminal = (!stages.empty() &&
                                     (stages.back().kind == StageKind::Top ||
                                      stages.back().kind == StageKind::Count ||
                                      stages.back().kind == StageKind::PercentileAgg))
                                        ? &stages.back()
                                        : nullptr;
        res.is_aggregation = (terminal != nullptr);

        std::unordered_map<std::string, std::uint64_t> counts;
        std::unordered_map<std::string, HdrHistogram> histos;
        std::unordered_map<std::string, double> sums;
        std::unordered_map<std::string, std::string> extracted;

        scan_fn(bm, [&](std::uint32_t doc_id, std::string_view line) {
            ++res.rows_scanned;
            extracted.clear();
            const LogRecord rec = parse_log_record(line);

            const std::size_t pre_stages = terminal ? (stages.size() - 1) : stages.size();
            for (std::size_t s = 0; s < pre_stages; ++s) {
                if (stages[s].kind == StageKind::Extract) {
                    (void)stages[s].extract_pat.match(line, extracted);
                } else if (stages[s].kind == StageKind::Where) {
                    if (!eval_where(stages[s], rec, line, extracted)) {
                        return;
                    }
                }
            }

            if (!terminal) {
                if (sample_limit == 0 || res.sample_lines.size() < sample_limit) {
                    res.sample_lines.emplace_back(doc_id, std::string(line));
                }
                return;
            }

            if (terminal->kind == StageKind::Top) {
                const std::string val = lookup_field_value(terminal->target_field, rec, line, extracted);
                if (!val.empty()) {
                    ++counts[val];
                }
            } else if (terminal->kind == StageKind::Count) {
                std::string g = terminal->by_field.empty()
                                    ? "*"
                                    : lookup_field_value(terminal->by_field, rec, line, extracted);
                if (g.empty()) g = "<missing>";
                ++counts[g];
            } else if (terminal->kind == StageKind::PercentileAgg) {
                std::string g = terminal->by_field.empty()
                                    ? "*"
                                    : lookup_field_value(terminal->by_field, rec, line, extracted);
                if (g.empty()) g = "<missing>";
                const std::string vstr = lookup_field_value(terminal->target_field, rec, line, extracted);
                if (!vstr.empty()) {
                    char* endp = nullptr;
                    const double v = std::strtod(vstr.c_str(), &endp);
                    if (endp != vstr.c_str()) {
                        histos[g].record_ms(v);
                        sums[g] += v;
                        ++counts[g];
                    }
                }
            }
        });

        if (terminal) {
            if (terminal->kind == StageKind::Top || terminal->kind == StageKind::Count) {
                res.metric_label = (terminal->kind == StageKind::Top)
                                       ? ("top(" + terminal->target_field + ")")
                                       : "count";
                for (const auto& [k, c] : counts) {
                    res.rows.push_back(PipeTableRow{k, static_cast<double>(c), c});
                }
                std::sort(res.rows.begin(), res.rows.end(), [](const PipeTableRow& a, const PipeTableRow& b) {
                    if (a.count != b.count) return a.count > b.count;
                    return a.group_key < b.group_key;
                });
                if (terminal->kind == StageKind::Top && res.rows.size() > terminal->top_n) {
                    res.rows.resize(terminal->top_n);
                }
            } else if (terminal->kind == StageKind::PercentileAgg) {
                res.metric_label = terminal->agg_func + "(" + terminal->target_field + ")";
                for (const auto& [g, h] : histos) {
                    double val = 0.0;
                    if (terminal->agg_func == "avg" || terminal->agg_func == "mean") {
                        val = h.mean_ms();
                    } else if (terminal->agg_func == "min") {
                        val = h.min_ms();
                    } else if (terminal->agg_func == "max") {
                        val = h.max_ms();
                    } else if (terminal->agg_func == "sum") {
                        val = sums[g];
                    } else {
                        val = h.percentile_ms(terminal->percentile);
                    }
                    res.rows.push_back(PipeTableRow{g, val, h.total_count()});
                }
                std::sort(res.rows.begin(), res.rows.end(), [](const PipeTableRow& a, const PipeTableRow& b) {
                    return a.value > b.value;
                });
            }
        }
    } catch (const std::exception& ex) {
        res.success = false;
        res.error_message = ex.what();
    }

    res.elapsed_micros =
        std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    return res;
}

}  // namespace log_engine
