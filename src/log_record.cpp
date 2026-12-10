#include "log_engine/log_record.hpp"

#include <cctype>

namespace log_engine {

namespace {

[[nodiscard]] inline bool is_digit(char c) noexcept {
    return c >= '0' && c <= '9';
}

[[nodiscard]] inline bool parse_uint_n(const char* p, std::size_t n, int& out) noexcept {
    int val = 0;
    for (std::size_t i = 0; i < n; ++i) {
        if (!is_digit(p[i])) {
            return false;
        }
        val = val * 10 + (p[i] - '0');
    }
    out = val;
    return true;
}

// Howard Hinnant's civil-from-days / days-from-civil algorithm (fast, no locale/tz locks).
[[nodiscard]] inline std::int64_t days_from_civil(int y, unsigned m, unsigned d) noexcept {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return static_cast<std::int64_t>(era) * 146097 + static_cast<std::int64_t>(doe) - 719468;
}

[[nodiscard]] inline std::string_view next_token(std::string_view& sv) noexcept {
    std::size_t i = 0;
    while (i < sv.size() && (sv[i] == ' ' || sv[i] == '\t')) {
        ++i;
    }
    if (i >= sv.size()) {
        sv = {};
        return {};
    }
    std::size_t j = i;
    while (j < sv.size() && sv[j] != ' ' && sv[j] != '\t') {
        ++j;
    }
    std::string_view tok = sv.substr(i, j - i);
    sv.remove_prefix(j);
    return tok;
}

[[nodiscard]] inline Severity parse_severity_token(std::string_view tok) noexcept {
    // Strip optional brackets [ERROR]
    if (tok.size() >= 3 && tok.front() == '[' && tok.back() == ']') {
        tok = tok.substr(1, tok.size() - 2);
    }
    if (tok == "TRACE" || tok == "trace") return Severity::Trace;
    if (tok == "DEBUG" || tok == "debug") return Severity::Debug;
    if (tok == "INFO" || tok == "info") return Severity::Info;
    if (tok == "WARN" || tok == "WARNING" || tok == "warn" || tok == "warning") return Severity::Warn;
    if (tok == "ERROR" || tok == "ERR" || tok == "error" || tok == "err") return Severity::Error;
    if (tok == "FATAL" || tok == "CRITICAL" || tok == "CRIT" || tok == "fatal") return Severity::Fatal;
    return Severity::Unknown;
}

[[nodiscard]] inline bool parse_uint16_sv(std::string_view sv, std::uint16_t& out) noexcept {
    if (sv.empty() || sv.size() > 5) return false;
    std::uint32_t val = 0;
    for (char c : sv) {
        if (!is_digit(c)) return false;
        val = val * 10 + static_cast<std::uint32_t>(c - '0');
    }
    if (val > 65535) return false;
    out = static_cast<std::uint16_t>(val);
    return true;
}

[[nodiscard]] inline bool parse_uint64_sv(std::string_view sv, std::uint64_t& out) noexcept {
    if (sv.empty()) return false;
    std::uint64_t val = 0;
    for (char c : sv) {
        if (!is_digit(c)) return false;
        val = val * 10 + static_cast<std::uint64_t>(c - '0');
    }
    out = val;
    return true;
}

[[nodiscard]] inline bool parse_double_ms(std::string_view sv, double& out_ms) noexcept {
    if (sv.empty()) return false;
    bool is_sec = false;
    if (sv.size() >= 2 && sv.ends_with("ms")) {
        sv.remove_suffix(2);
    } else if (sv.size() >= 1 && sv.back() == 's') {
        sv.remove_suffix(1);
        is_sec = true;
    }
    if (sv.empty()) return false;
    double val = 0.0;
    double frac = 0.0;
    double div = 1.0;
    bool saw_dot = false;
    bool saw_digit = false;
    for (char c : sv) {
        if (is_digit(c)) {
            saw_digit = true;
            if (!saw_dot) {
                val = val * 10.0 + static_cast<double>(c - '0');
            } else {
                div *= 10.0;
                frac += static_cast<double>(c - '0') / div;
            }
        } else if (c == '.' && !saw_dot) {
            saw_dot = true;
        } else {
            return false;
        }
    }
    if (!saw_digit) return false;
    out_ms = (val + frac) * (is_sec ? 1000.0 : 1.0);
    return true;
}

}  // namespace

bool parse_timestamp_fast(std::string_view tok, std::int64_t& out_epoch_sec,
                          std::int64_t* out_epoch_ms) noexcept {
    if (tok.size() >= 3 && tok.front() == '[' && tok.back() == ']') {
        tok = tok.substr(1, tok.size() - 2);
    }
    // Check ISO-8601 prefix: YYYY-MM-DDTHH:MM:SS(.mmm)...
    if (tok.size() >= 19 && tok[4] == '-' && tok[7] == '-' &&
        (tok[10] == 'T' || tok[10] == 't' || tok[10] == ' ') &&
        tok[13] == ':' && tok[16] == ':') {
        int year = 0, month = 0, day = 0, hour = 0, min = 0, sec = 0;
        if (!parse_uint_n(tok.data(), 4, year) ||
            !parse_uint_n(tok.data() + 5, 2, month) ||
            !parse_uint_n(tok.data() + 8, 2, day) ||
            !parse_uint_n(tok.data() + 11, 2, hour) ||
            !parse_uint_n(tok.data() + 14, 2, min) ||
            !parse_uint_n(tok.data() + 17, 2, sec)) {
            return false;
        }
        if (month < 1 || month > 12 || day < 1 || day > 31 ||
            hour < 0 || hour > 23 || min < 0 || min > 59 || sec < 0 || sec > 60) {
            return false;
        }
        const std::int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
        out_epoch_sec = days * 86400LL + static_cast<std::int64_t>(hour) * 3600LL +
                        static_cast<std::int64_t>(min) * 60LL + static_cast<std::int64_t>(sec);
        std::int64_t ms_frac = 0;
        if (tok.size() >= 21 && tok[19] == '.') {
            std::size_t pos = 20;
            int mult = 100;
            while (pos < tok.size() && is_digit(tok[pos]) && mult >= 1) {
                ms_frac += (tok[pos] - '0') * mult;
                mult /= 10;
                ++pos;
            }
        }
        if (out_epoch_ms) *out_epoch_ms = out_epoch_sec * 1000LL + ms_frac;
        return true;
    }

    // Check pure integer epoch (10 digits seconds or 13 digits ms)
    if (tok.size() >= 9 && tok.size() <= 13) {
        std::int64_t val = 0;
        for (char c : tok) {
            if (!is_digit(c)) return false;
            val = val * 10 + (c - '0');
        }
        if (tok.size() == 13) {
            out_epoch_sec = val / 1000;
            if (out_epoch_ms) *out_epoch_ms = val;
        } else {
            out_epoch_sec = val;
            if (out_epoch_ms) *out_epoch_ms = val * 1000LL;
        }
        return true;
    }

    return false;
}

LogRecord parse_log_record(std::string_view line) noexcept {
    LogRecord rec;
    std::string_view rem = line;

    // 1. Optional timestamp token
    std::string_view saved = rem;
    std::string_view tok = next_token(rem);
    if (tok.empty()) {
        return rec;
    }

    std::int64_t ts = 0;
    std::int64_t ts_ms = 0;
    if (parse_timestamp_fast(tok, ts, &ts_ms)) {
        rec.timestamp_sec = ts;
        rec.timestamp_ms = ts_ms;
    } else {
        // Might be "YYYY-MM-DD" followed by "HH:MM:SS"
        if (tok.size() == 10 && tok[4] == '-' && tok[7] == '-') {
            std::string_view rem2 = rem;
            std::string_view tok2 = next_token(rem2);
            if (tok2.size() >= 8 && tok2[2] == ':' && tok2[5] == ':') {
                int y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
                if (parse_uint_n(tok.data(), 4, y) &&
                    parse_uint_n(tok.data() + 5, 2, m) &&
                    parse_uint_n(tok.data() + 8, 2, d) &&
                    parse_uint_n(tok2.data(), 2, hh) &&
                    parse_uint_n(tok2.data() + 3, 2, mm) &&
                    parse_uint_n(tok2.data() + 6, 2, ss)) {
                    rec.timestamp_sec = days_from_civil(y, static_cast<unsigned>(m), static_cast<unsigned>(d)) * 86400LL +
                                        static_cast<std::int64_t>(hh) * 3600LL +
                                        static_cast<std::int64_t>(mm) * 60LL +
                                        static_cast<std::int64_t>(ss);
                    rec.timestamp_ms = rec.timestamp_sec * 1000LL;
                    rem = rem2;
                } else {
                    rem = saved;
                }
            } else {
                rem = saved;
            }
        } else {
            rem = saved;
        }
    }

    // 2. Scan leading metadata tokens (severity and key=value fields) before message body
    while (!rem.empty()) {
        std::string_view before_tok = rem;
        std::string_view t = next_token(rem);
        if (t.empty()) break;

        if (rec.severity == Severity::Unknown) {
            Severity sev = parse_severity_token(t);
            if (sev != Severity::Unknown) {
                rec.severity = sev;
                continue;
            }
        }

        if (t.starts_with("service=") || t.starts_with("svc=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.service = val;
            continue;
        }
        if (t.starts_with("route=") || t.starts_with("path=") || t.starts_with("uri=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.route = val;
            continue;
        }
        if (t.starts_with("status=") || t.starts_with("code=")) {
            const std::size_t eq = t.find('=');
            std::uint16_t st = 0;
            if (parse_uint16_sv(t.substr(eq + 1), st)) {
                rec.http_status = st;
            }
            continue;
        }
        if (t.starts_with("level=") || t.starts_with("lvl=")) {
            const std::size_t eq = t.find('=');
            Severity sev = parse_severity_token(t.substr(eq + 1));
            if (sev != Severity::Unknown) {
                rec.severity = sev;
            }
            continue;
        }
        if (t.starts_with("region=") || t.starts_with("az=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.region = val;
            continue;
        }
        if (t.starts_with("trace_id=") || t.starts_with("request_id=") ||
            t.starts_with("correlation_id=") || t.starts_with("req_id=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.trace_id = val;
            continue;
        }
        if (t.starts_with("span_id=") || t.starts_with("span=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.span_id = val;
            continue;
        }
        if (t.starts_with("latency_ms=") || t.starts_with("duration_ms=") ||
            t.starts_with("latency=") || t.starts_with("duration=") || t.starts_with("dur=")) {
            const std::size_t eq = t.find('=');
            double ms = 0.0;
            if (parse_double_ms(t.substr(eq + 1), ms)) {
                rec.latency_ms = ms;
            }
            continue;
        }
        if (t.starts_with("host=") || t.starts_with("node=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.host = val;
            continue;
        }
        if (t.starts_with("version=") || t.starts_with("ver=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.version = val;
            continue;
        }
        if (t.starts_with("user_agent=") || t.starts_with("ua=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.user_agent = val;
            continue;
        }
        if (t.starts_with("source_ip=") || t.starts_with("client_ip=") || t.starts_with("src_ip=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.source_ip = val;
            continue;
        }
        if (t.starts_with("user=") || t.starts_with("user_id=") || t.starts_with("username=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.user_id = val;
            continue;
        }
        if (t.starts_with("session=") || t.starts_with("session_id=") || t.starts_with("session_token=")) {
            const std::size_t eq = t.find('=');
            std::string_view val = t.substr(eq + 1);
            if (!val.empty()) rec.session_token = val;
            continue;
        }
        if (t.starts_with("bytes_out=") || t.starts_with("response_bytes=") || t.starts_with("resp_bytes=")) {
            const std::size_t eq = t.find('=');
            std::uint64_t b = 0;
            if (parse_uint64_sv(t.substr(eq + 1), b)) {
                rec.bytes_out = b;
            }
            continue;
        }
        if (t == "DEPLOY" || t == "FEATURE_FLAG_ON" || t == "FEATURE_FLAG_OFF" || t == "CONFIG_CHANGE") {
            while (!before_tok.empty() && (before_tok.front() == ' ' || before_tok.front() == '\t')) {
                before_tok.remove_prefix(1);
            }
            rec.deploy_marker = before_tok;
            rec.message = before_tok;
            return rec;
        }

        // First non-metadata token starts the message body
        while (!before_tok.empty() && (before_tok.front() == ' ' || before_tok.front() == '\t')) {
            before_tok.remove_prefix(1);
        }
        rec.message = before_tok;
        return rec;
    }

    return rec;
}

}  // namespace log_engine
