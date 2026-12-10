#pragma once

#include "log_engine/hdr_histogram.hpp"
#include "log_engine/inverted_index.hpp"
#include "log_engine/pii_redactor.hpp"
#include "log_engine/roaring_bitmap.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace log_engine {

struct PipeTableRow {
    std::string group_key;
    double value = 0.0;
    std::uint64_t count = 0;
};

struct PipeQueryResult {
    bool success = true;
    std::string error_message;
    std::uint64_t bitmap_matches = 0;
    std::uint64_t rows_scanned = 0;
    double elapsed_micros = 0.0;

    // Aggregated output (when pipe has top/count/p99/avg/etc.)
    bool is_aggregation = false;
    std::string metric_label;
    std::vector<PipeTableRow> rows;

    // Raw matching lines (when no aggregation stage is used, bounded by `sample_limit`)
    std::vector<std::pair<std::uint32_t, std::string>> sample_lines;
};

/**
 * @brief Recursive-Descent Pipe-Based Query Language (Splunk SPL / Loki LogQL-Lite).
 *
 * Examples:
 *   `service:payment level:ERROR | extract "err_code=(?P<code>\w+)" | top 5 code`
 *   `endpoint:/checkout | p99(latency_ms) by region`
 *   `(level:ERROR OR level:FATAL) AND service:checkout | where latency_ms > 200 | count by host`
 *
 * Compiles filter expressions into Roaring Bitmap intersections and executes
 * pipe stages via streaming aggregation without loading all matching lines into RAM.
 */
class PipeQueryEngine {
public:
    /**
     * @brief Execute a pipe query over a memory-mapped file (or custom doc_id line provider).
     */
    [[nodiscard]] static PipeQueryResult execute(
        std::string_view query_str,
        const InvertedIndex& index,
        const std::string& log_file_path,
        std::size_t sample_limit = 50);

    /**
     * @brief Execute a pipe query using an in-memory line stream callback (useful for tests/replay).
     */
    [[nodiscard]] static PipeQueryResult execute_with_scanner(
        std::string_view query_str,
        const InvertedIndex& index,
        const std::function<void(const RoaringBitmap&,
                                 const std::function<void(std::uint32_t, std::string_view)>&)>& scan_fn,
        std::size_t sample_limit = 50);
};

}  // namespace log_engine
