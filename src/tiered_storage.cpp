#include "log_engine/tiered_storage.hpp"

#include <zstd.h>

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace log_engine {

namespace {

constexpr char kMagic[8] = {'Z', 'C', 'O', 'L', '1', '\0', '\0', '\0'};

void append_u32(std::string& dst, std::uint32_t v) {
    dst.append(reinterpret_cast<const char*>(&v), sizeof(v));
}

void append_u64(std::string& dst, std::uint64_t v) {
    dst.append(reinterpret_cast<const char*>(&v), sizeof(v));
}

void append_i64(std::string& dst, std::int64_t v) {
    dst.append(reinterpret_cast<const char*>(&v), sizeof(v));
}

void append_varint_u64(std::string& dst, std::uint64_t v) {
    while (v >= 0x80ULL) {
        dst.push_back(static_cast<char>((v & 0x7FULL) | 0x80ULL));
        v >>= 7;
    }
    dst.push_back(static_cast<char>(v));
}

std::uint64_t zigzag_encode(std::int64_t v) noexcept {
    return (static_cast<std::uint64_t>(v) << 1) ^ static_cast<std::uint64_t>(v >> 63);
}

std::int64_t zigzag_decode(std::uint64_t v) noexcept {
    return static_cast<std::int64_t>((v >> 1) ^ (~(v & 1ULL) + 1ULL));
}

std::uint64_t read_varint_u64(const char*& p, const char* end) {
    std::uint64_t res = 0;
    int shift = 0;
    while (p < end) {
        const unsigned char b = static_cast<unsigned char>(*p++);
        res |= static_cast<std::uint64_t>(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0) break;
        shift += 7;
    }
    return res;
}

template <typename T>
T read_pod(const char*& p) {
    T v{};
    std::memcpy(&v, p, sizeof(T));
    p += sizeof(T);
    return v;
}

std::string zstd_compress_buf(const char* data, std::size_t len, int level) {
    if (len == 0) return {};
    const std::size_t bound = ZSTD_compressBound(len);
    std::string out(bound, '\0');
    const std::size_t sz = ZSTD_compress(out.data(), bound, data, len, level);
    if (ZSTD_isError(sz)) {
        throw std::runtime_error(std::string("ZSTD_compress failed: ") + ZSTD_getErrorName(sz));
    }
    out.resize(sz);
    return out;
}

std::string zstd_decompress_buf(const char* comp, std::size_t comp_len, std::size_t raw_len) {
    if (raw_len == 0) return {};
    std::string out(raw_len, '\0');
    const std::size_t sz = ZSTD_decompress(out.data(), raw_len, comp, comp_len);
    if (ZSTD_isError(sz)) {
        throw std::runtime_error(std::string("ZSTD_decompress failed: ") + ZSTD_getErrorName(sz));
    }
    out.resize(sz);
    return out;
}

void write_compressed_block(std::string& file_buf, const char* raw, std::size_t raw_len, int level) {
    std::string comp = zstd_compress_buf(raw, raw_len, level);
    append_u64(file_buf, static_cast<std::uint64_t>(raw_len));
    append_u64(file_buf, static_cast<std::uint64_t>(comp.size()));
    file_buf.append(comp);
}

std::string read_compressed_block(const char*& p, const char* end) {
    if (p + 16 > end) throw std::runtime_error("Corrupt zcol block header");
    const std::uint64_t raw_len = read_pod<std::uint64_t>(p);
    const std::uint64_t comp_len = read_pod<std::uint64_t>(p);
    if (p + comp_len > end) throw std::runtime_error("Corrupt zcol block payload");
    std::string raw = zstd_decompress_buf(p, static_cast<std::size_t>(comp_len),
                                          static_cast<std::size_t>(raw_len));
    p += comp_len;
    return raw;
}

std::string serialize_dict(const std::vector<std::string>& dict) {
    std::string buf;
    append_u32(buf, static_cast<std::uint32_t>(dict.size()));
    for (const auto& s : dict) {
        append_u32(buf, static_cast<std::uint32_t>(s.size()));
        buf.append(s);
    }
    return buf;
}

std::vector<std::string> deserialize_dict(const std::string& raw) {
    const char* p = raw.data();
    const char* end = p + raw.size();
    const std::uint32_t count = read_pod<std::uint32_t>(p);
    std::vector<std::string> dict;
    dict.reserve(count);
    for (std::uint32_t i = 0; i < count && p < end; ++i) {
        const std::uint32_t len = read_pod<std::uint32_t>(p);
        dict.emplace_back(p, len);
        p += len;
    }
    return dict;
}

}  // namespace

TieredColumnarStore::TieredColumnarStore(TieredStorageConfig config) : config_(std::move(config)) {
    if (config_.segment_seconds <= 0) config_.segment_seconds = 900;
    if (!config_.storage_dir.empty()) {
        std::filesystem::create_directories(config_.storage_dir);
    }
}

std::uint16_t TieredColumnarStore::intern_dict(std::vector<std::string>& dict, std::string_view val) {
    for (std::size_t i = 0; i < dict.size(); ++i) {
        if (dict[i] == val) return static_cast<std::uint16_t>(i);
    }
    if (dict.size() >= 65535) return 0;
    dict.emplace_back(val);
    return static_cast<std::uint16_t>(dict.size() - 1);
}

void TieredColumnarStore::append(const LogRecord& rec, std::string_view redacted_line) {
    const std::int64_t ts = rec.timestamp_sec;
    const std::int64_t bucket = (ts >= 0) ? (ts - (ts % config_.segment_seconds)) : 0;

    if (active_.bucket_start >= 0 && bucket != active_.bucket_start && !active_.timestamps.empty()) {
        flush_active_segment();
    }
    if (active_.bucket_start < 0) {
        active_.bucket_start = bucket;
    }

    active_.min_ts = std::min(active_.min_ts, ts);
    active_.max_ts = std::max(active_.max_ts, ts);
    active_.raw_bytes += redacted_line.size() + 1;

    active_.timestamps.push_back(ts);
    active_.severities.push_back(static_cast<std::uint8_t>(rec.severity));
    active_.statuses.push_back(rec.http_status);
    active_.svc_ids.push_back(intern_dict(active_.svc_dict, rec.service));
    active_.route_ids.push_back(intern_dict(active_.route_dict, rec.route));
    active_.msg_lengths.push_back(static_cast<std::uint32_t>(redacted_line.size()));
    active_.msg_blob.append(redacted_line);
}

void TieredColumnarStore::flush() {
    if (!active_.timestamps.empty()) {
        flush_active_segment();
    }
}

void TieredColumnarStore::flush_active_segment() {
    if (active_.timestamps.empty() || config_.storage_dir.empty()) {
        active_.clear();
        return;
    }

    const std::uint32_t rows = static_cast<std::uint32_t>(active_.timestamps.size());
    std::string file_buf;
    file_buf.append(kMagic, 8);
    append_i64(file_buf, active_.min_ts);
    append_i64(file_buf, active_.max_ts);
    append_u32(file_buf, rows);

    // Column 1: Delta + ZigZag + varint timestamps
    std::string ts_raw;
    append_i64(ts_raw, active_.timestamps[0]);
    for (std::size_t i = 1; i < rows; ++i) {
        const std::int64_t delta = active_.timestamps[i] - active_.timestamps[i - 1];
        append_varint_u64(ts_raw, zigzag_encode(delta));
    }
    write_compressed_block(file_buf, ts_raw.data(), ts_raw.size(), config_.zstd_level);

    // Column 2: Severities
    write_compressed_block(file_buf,
                           reinterpret_cast<const char*>(active_.severities.data()),
                           active_.severities.size(),
                           config_.zstd_level);

    // Column 3: HTTP Statuses
    write_compressed_block(file_buf,
                           reinterpret_cast<const char*>(active_.statuses.data()),
                           active_.statuses.size() * sizeof(std::uint16_t),
                           config_.zstd_level);

    // Column 4: Service dictionary + uint16 IDs
    const std::string svc_dict_raw = serialize_dict(active_.svc_dict);
    write_compressed_block(file_buf, svc_dict_raw.data(), svc_dict_raw.size(), config_.zstd_level);
    write_compressed_block(file_buf,
                           reinterpret_cast<const char*>(active_.svc_ids.data()),
                           active_.svc_ids.size() * sizeof(std::uint16_t),
                           config_.zstd_level);

    // Column 5: Route dictionary + uint16 IDs
    const std::string route_dict_raw = serialize_dict(active_.route_dict);
    write_compressed_block(file_buf, route_dict_raw.data(), route_dict_raw.size(), config_.zstd_level);
    write_compressed_block(file_buf,
                           reinterpret_cast<const char*>(active_.route_ids.data()),
                           active_.route_ids.size() * sizeof(std::uint16_t),
                           config_.zstd_level);

    // Column 6: Message lengths + raw message blob
    write_compressed_block(file_buf,
                           reinterpret_cast<const char*>(active_.msg_lengths.data()),
                           active_.msg_lengths.size() * sizeof(std::uint32_t),
                           config_.zstd_level);
    write_compressed_block(file_buf, active_.msg_blob.data(), active_.msg_blob.size(), config_.zstd_level);

    const std::string fname =
        "seg_" + std::to_string(active_.min_ts) + "_" + std::to_string(active_.max_ts) + "_" +
        std::to_string(++seq_id_) + ".zcol";
    const std::filesystem::path fpath = std::filesystem::path(config_.storage_dir) / fname;
    {
        std::ofstream ofs(fpath, std::ios::binary | std::ios::trunc);
        ofs.write(file_buf.data(), static_cast<std::streamsize>(file_buf.size()));
    }

    SegmentMeta meta;
    meta.file_path = fpath.string();
    meta.min_ts = active_.min_ts;
    meta.max_ts = active_.max_ts;
    meta.row_count = rows;
    meta.raw_bytes = active_.raw_bytes;
    meta.compressed_bytes = file_buf.size();
    manifest_.push_back(std::move(meta));

    active_.clear();
}

TieredQueryStats TieredColumnarStore::query_range(std::int64_t start_ts,
                                                  std::int64_t end_ts,
                                                  std::string_view service_filter,
                                                  std::size_t limit) const {
    TieredQueryStats stats;
    stats.total_segments = manifest_.size();

    for (const auto& seg : manifest_) {
        if (seg.max_ts < start_ts || seg.min_ts > end_ts) {
            ++stats.segments_skipped;
            continue;
        }
        ++stats.segments_scanned;

        std::ifstream ifs(seg.file_path, std::ios::binary);
        if (!ifs) continue;
        std::string buf((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        if (buf.size() < 28 || std::memcmp(buf.data(), kMagic, 8) != 0) continue;

        const char* p = buf.data() + 8;
        const char* end = buf.data() + buf.size();
        (void)read_pod<std::int64_t>(p);  // min_ts
        (void)read_pod<std::int64_t>(p);  // max_ts
        const std::uint32_t rows = read_pod<std::uint32_t>(p);

        const std::string ts_raw = read_compressed_block(p, end);
        const std::string sev_raw = read_compressed_block(p, end);
        const std::string status_raw = read_compressed_block(p, end);
        const std::vector<std::string> svc_dict = deserialize_dict(read_compressed_block(p, end));
        const std::string svc_ids_raw = read_compressed_block(p, end);
        const std::vector<std::string> route_dict = deserialize_dict(read_compressed_block(p, end));
        const std::string route_ids_raw = read_compressed_block(p, end);
        const std::string msg_lens_raw = read_compressed_block(p, end);
        const std::string msg_blob = read_compressed_block(p, end);

        std::vector<std::int64_t> ts_vec(rows);
        {
            const char* tp = ts_raw.data();
            const char* tend = tp + ts_raw.size();
            ts_vec[0] = read_pod<std::int64_t>(tp);
            for (std::uint32_t i = 1; i < rows; ++i) {
                ts_vec[i] = ts_vec[i - 1] + zigzag_decode(read_varint_u64(tp, tend));
            }
        }

        const auto* sevs = reinterpret_cast<const std::uint8_t*>(sev_raw.data());
        const auto* statuses = reinterpret_cast<const std::uint16_t*>(status_raw.data());
        const auto* svc_ids = reinterpret_cast<const std::uint16_t*>(svc_ids_raw.data());
        const auto* route_ids = reinterpret_cast<const std::uint16_t*>(route_ids_raw.data());
        const auto* msg_lens = reinterpret_cast<const std::uint32_t*>(msg_lens_raw.data());

        std::size_t msg_off = 0;
        for (std::uint32_t i = 0; i < rows; ++i) {
            const std::uint32_t mlen = msg_lens[i];
            const std::int64_t t = ts_vec[i];
            const std::string& svc = svc_dict[svc_ids[i]];
            if (t >= start_ts && t <= end_ts &&
                (service_filter.empty() || svc == service_filter)) {
                TieredLogRow r;
                r.timestamp_sec = t;
                r.severity = static_cast<Severity>(sevs[i]);
                r.http_status = statuses[i];
                r.service = svc;
                r.route = route_dict[route_ids[i]];
                r.message = msg_blob.substr(msg_off, mlen);
                stats.rows.push_back(std::move(r));
                if (limit > 0 && stats.rows.size() >= limit) {
                    return stats;
                }
            }
            msg_off += mlen;
        }
    }

    return stats;
}

std::uint64_t TieredColumnarStore::total_raw_bytes() const noexcept {
    std::uint64_t sum = 0;
    for (const auto& s : manifest_) sum += s.raw_bytes;
    return sum;
}

std::uint64_t TieredColumnarStore::total_compressed_bytes() const noexcept {
    std::uint64_t sum = 0;
    for (const auto& s : manifest_) sum += s.compressed_bytes;
    return sum;
}

double TieredColumnarStore::compression_ratio() const noexcept {
    const std::uint64_t comp = total_compressed_bytes();
    return comp > 0 ? static_cast<double>(total_raw_bytes()) / static_cast<double>(comp) : 0.0;
}

}  // namespace log_engine
