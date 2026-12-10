#pragma once

#include "log_engine/log_record.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace log_engine {

struct TieredStorageConfig {
    std::string storage_dir;
    std::int64_t segment_seconds = 900;  // 15-minute immutable segments
    int zstd_level = 3;
};

struct SegmentMeta {
    std::string file_path;
    std::int64_t min_ts = 0;
    std::int64_t max_ts = 0;
    std::uint32_t row_count = 0;
    std::uint64_t raw_bytes = 0;
    std::uint64_t compressed_bytes = 0;
};

struct TieredLogRow {
    std::int64_t timestamp_sec = 0;
    Severity severity = Severity::Unknown;
    std::uint16_t http_status = 0;
    std::string service;
    std::string route;
    std::string message;
};

struct TieredQueryStats {
    std::size_t total_segments = 0;
    std::size_t segments_scanned = 0;
    std::size_t segments_skipped = 0;
    std::vector<TieredLogRow> rows;
};

/**
 * @brief Tiered Storage & Columnar Block Compression Engine (Zstd + Time-Partitioned Segments).
 *
 * Partitions incoming redacted logs into immutable time-bucketed segments (default 15 min).
 * Each segment is encoded column-by-column:
 *  - Timestamps: delta + ZigZag + varint + Zstd
 *  - Services & Routes: dictionary-encoded uint16 IDs + Zstd
 *  - Severities & HTTP statuses: packed columnar arrays + Zstd
 *  - Messages: length-prefixed block + Zstd
 * Maintains a sparse min/max timestamp index so historical queries decompress
 * only matching segments.
 */
class TieredColumnarStore {
public:
    explicit TieredColumnarStore(TieredStorageConfig config);

    void append(const LogRecord& rec, std::string_view redacted_line);
    void flush();

    [[nodiscard]] TieredQueryStats query_range(std::int64_t start_ts,
                                               std::int64_t end_ts,
                                               std::string_view service_filter = "",
                                               std::size_t limit = 200) const;

    [[nodiscard]] const std::vector<SegmentMeta>& segments() const noexcept { return manifest_; }
    [[nodiscard]] std::uint64_t total_raw_bytes() const noexcept;
    [[nodiscard]] std::uint64_t total_compressed_bytes() const noexcept;
    [[nodiscard]] double compression_ratio() const noexcept;

private:
    struct ActiveSegment {
        std::int64_t bucket_start = -1;
        std::int64_t min_ts = INT64_MAX;
        std::int64_t max_ts = INT64_MIN;
        std::uint64_t raw_bytes = 0;
        std::vector<std::int64_t> timestamps;
        std::vector<std::uint8_t> severities;
        std::vector<std::uint16_t> statuses;
        std::vector<std::string> svc_dict;
        std::vector<std::uint16_t> svc_ids;
        std::vector<std::string> route_dict;
        std::vector<std::uint16_t> route_ids;
        std::vector<std::uint32_t> msg_lengths;
        std::string msg_blob;

        void clear() {
            bucket_start = -1;
            min_ts = INT64_MAX;
            max_ts = INT64_MIN;
            raw_bytes = 0;
            timestamps.clear();
            severities.clear();
            statuses.clear();
            svc_dict.clear();
            svc_ids.clear();
            route_dict.clear();
            route_ids.clear();
            msg_lengths.clear();
            msg_blob.clear();
        }
    };

    void flush_active_segment();
    static std::uint16_t intern_dict(std::vector<std::string>& dict, std::string_view val);

    TieredStorageConfig config_;
    ActiveSegment active_;
    std::vector<SegmentMeta> manifest_;
    std::uint64_t seq_id_ = 0;
};

}  // namespace log_engine
