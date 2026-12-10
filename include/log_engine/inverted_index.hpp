#pragma once

#include "log_engine/log_record.hpp"
#include "log_engine/roaring_bitmap.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace log_engine {

struct InvertedIndexConfig {
    std::size_t max_memory_bytes = 64ULL * 1024ULL * 1024ULL;  // 64 MB default RAM cap
    bool index_body_keywords = true;
    std::size_t max_body_terms = 50000;
};

struct IndexQueryResult {
    std::uint64_t total_matches = 0;
    double elapsed_micros = 0.0;
    std::vector<std::uint32_t> doc_ids;
};

/**
 * @brief Memory-Budgeted Inverted Index backed by Compressed Roaring Bitmaps.
 *
 * Indexes structured fields (`level:ERROR`, `service:payments`, `route:/pay`,
 * `region:ap-south`, `status:503`) and bounded message keywords on redacted log lines.
 * Supports sub-millisecond multi-keyword boolean queries (`AND`, `OR`).
 */
class InvertedIndex {
public:
    explicit InvertedIndex(InvertedIndexConfig config = {});

    /**
     * @brief Index a redacted log line at document ID `doc_id`.
     */
    void add_document(std::uint32_t doc_id, const LogRecord& rec, std::string_view redacted_line);

    /**
     * @brief Run Run-Length Encoding optimization across all posting bitmaps.
     */
    void optimize();

    /**
     * @brief Evaluate a boolean query string like:
     *   `level:ERROR AND service:payments AND region:ap-south`
     *   `service:checkout AND (level:ERROR OR level:FATAL)`
     */
    [[nodiscard]] IndexQueryResult query(std::string_view query_str, std::size_t limit = 100) const;

    [[nodiscard]] std::size_t term_count() const noexcept { return postings_.size(); }
    [[nodiscard]] std::uint32_t document_count() const noexcept { return doc_count_; }
    [[nodiscard]] std::size_t estimated_memory_bytes() const noexcept { return approx_bytes_; }
    [[nodiscard]] std::size_t exact_bitmap_memory_bytes() const noexcept;
    [[nodiscard]] bool budget_evictions_triggered() const noexcept { return budget_saturated_; }
    [[nodiscard]] const RoaringBitmap* lookup_term(std::string_view term) const;

    void merge_from(const InvertedIndex& other);

private:
    void add_posting(std::string_view term, std::uint32_t doc_id, bool is_structured_field);
    void enforce_budget_if_needed();

    InvertedIndexConfig config_;
    std::unordered_map<std::string, RoaringBitmap> postings_;
    std::unordered_map<std::string, bool> is_structured_term_;
    std::uint32_t doc_count_ = 0;
    std::size_t approx_bytes_ = 0;
    std::size_t body_term_count_ = 0;
    bool budget_saturated_ = false;
};

}  // namespace log_engine
