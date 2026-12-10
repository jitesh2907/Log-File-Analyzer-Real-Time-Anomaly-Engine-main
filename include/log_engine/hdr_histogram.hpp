#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace log_engine {

/**
 * @brief Bounded-memory High Dynamic Range (HDR) Histogram.
 *
 * Records values in integer microseconds (`[1 us .. 3,600,000,000 us]`, i.e., 1 us to 1 hour)
 * with configurable significant value digits (default 2 -> <= 1% relative bucket error)
 * in O(1) time and zero sorting overhead.
 */
class HdrHistogram {
public:
    explicit HdrHistogram(std::uint64_t lowest_trackable_us = 1,
                          std::uint64_t highest_trackable_us = 3600ULL * 1000000ULL,
                          int significant_digits = 2);

    void record_us(std::uint64_t value_us);
    void record_ms(double value_ms);

    [[nodiscard]] double percentile_ms(double percentile) const noexcept;
    [[nodiscard]] double min_ms() const noexcept;
    [[nodiscard]] double max_ms() const noexcept;
    [[nodiscard]] double mean_ms() const noexcept;
    [[nodiscard]] std::uint64_t total_count() const noexcept { return total_count_; }
    [[nodiscard]] std::size_t memory_bytes() const noexcept {
        return sizeof(*this) + counts_.capacity() * sizeof(std::uint64_t);
    }

    void merge_from(const HdrHistogram& other);

private:
    std::size_t counts_index_for(std::uint64_t value) const noexcept;
    std::uint64_t value_from_index(std::size_t idx) const noexcept;

    std::uint64_t lowest_ = 1;
    std::uint64_t highest_ = 3600000000ULL;
    std::uint32_t sub_bucket_count_ = 0;
    std::uint32_t sub_bucket_half_count_ = 0;
    std::uint32_t sub_bucket_mask_ = 0;
    int unit_magnitude_ = 0;
    int sub_bucket_half_count_magnitude_ = 0;
    std::uint32_t bucket_count_ = 0;

    std::vector<std::uint64_t> counts_;
    std::uint64_t total_count_ = 0;
    std::uint64_t min_val_ = UINT64_MAX;
    std::uint64_t max_val_ = 0;
    long double sum_us_ = 0.0L;
};

struct EndpointLatencySummary {
    std::string service;
    std::string route;
    std::uint64_t count = 0;
    double p50_ms = 0.0;
    double p95_ms = 0.0;
    double p99_ms = 0.0;
    double p999_ms = 0.0;
    double max_ms = 0.0;
    double mean_ms = 0.0;
};

/**
 * @brief Tracks per-(service, route) and per-time-window HDR Histograms.
 */
class EndpointLatencyTracker {
public:
    explicit EndpointLatencyTracker(std::int64_t window_seconds = 60);

    void observe(std::int64_t timestamp_sec,
                 std::string_view service,
                 std::string_view route,
                 double latency_ms);

    [[nodiscard]] std::vector<EndpointLatencySummary> summaries() const;

    /**
     * @brief Query exact tail latencies for a specific endpoint across [start_ts, end_ts].
     */
    [[nodiscard]] EndpointLatencySummary query_slice(std::string_view service,
                                                     std::string_view route,
                                                     std::int64_t start_ts,
                                                     std::int64_t end_ts) const;

    void merge_from(const EndpointLatencyTracker& other);

private:
    std::int64_t window_seconds_ = 60;
    std::unordered_map<std::string, HdrHistogram> overall_;
    // endpoint_key -> (window_start_ts -> HdrHistogram)
    std::unordered_map<std::string, std::map<std::int64_t, HdrHistogram>> slices_;
};

}  // namespace log_engine
