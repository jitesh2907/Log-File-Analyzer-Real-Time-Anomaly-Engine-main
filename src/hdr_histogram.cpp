#include "log_engine/hdr_histogram.hpp"

#include <algorithm>
#include <bit>
#include <cmath>

namespace log_engine {

namespace {

std::string make_ep_key(std::string_view svc, std::string_view rte) {
    std::string k;
    k.reserve(svc.size() + 1 + rte.size());
    k.append(svc);
    k.push_back('|');
    k.append(rte);
    return k;
}

}  // namespace

HdrHistogram::HdrHistogram(std::uint64_t lowest_trackable_us,
                           std::uint64_t highest_trackable_us,
                           int significant_digits)
    : lowest_(std::max<std::uint64_t>(1, lowest_trackable_us)),
      highest_(std::max<std::uint64_t>(lowest_ * 2, highest_trackable_us)) {
    const int digits = std::clamp(significant_digits, 1, 4);
    std::uint64_t largest_with_single_unit = 2;
    for (int i = 0; i < digits; ++i) {
        largest_with_single_unit *= 10;
    }

    const int sub_mag = static_cast<int>(std::ceil(std::log2(static_cast<double>(largest_with_single_unit))));
    sub_bucket_half_count_magnitude_ = std::max(1, sub_mag - 1);
    unit_magnitude_ = static_cast<int>(std::floor(std::log2(static_cast<double>(lowest_))));

    sub_bucket_count_ = 1U << (sub_bucket_half_count_magnitude_ + 1);
    sub_bucket_half_count_ = sub_bucket_count_ >> 1;
    sub_bucket_mask_ = (sub_bucket_count_ - 1) << unit_magnitude_;

    // Count buckets needed to cover highest_
    std::uint64_t smallest_untrackable = static_cast<std::uint64_t>(sub_bucket_count_) << unit_magnitude_;
    bucket_count_ = 1;
    while (smallest_untrackable <= highest_) {
        smallest_untrackable <<= 1;
        ++bucket_count_;
    }

    const std::size_t total_len =
        static_cast<std::size_t>(bucket_count_ + 1) * static_cast<std::size_t>(sub_bucket_half_count_);
    counts_.assign(total_len, 0ULL);
}

std::size_t HdrHistogram::counts_index_for(std::uint64_t value) const noexcept {
    if (value > highest_) value = highest_;
    const int pow2ceiling = std::max(
        sub_bucket_half_count_magnitude_ + 1 + unit_magnitude_,
        static_cast<int>(std::bit_width(value | sub_bucket_mask_)));
    const int bucket_idx = pow2ceiling - (sub_bucket_half_count_magnitude_ + 1 + unit_magnitude_);
    const int shift = bucket_idx + unit_magnitude_;
    const std::uint32_t sub_idx = static_cast<std::uint32_t>(value >> shift);
    std::size_t idx = 0;
    if (bucket_idx == 0) {
        idx = sub_idx;
    } else {
        idx = static_cast<std::size_t>(bucket_idx + 1) * sub_bucket_half_count_ +
              (sub_idx - sub_bucket_half_count_);
    }
    return std::min(idx, counts_.size() - 1);
}

std::uint64_t HdrHistogram::value_from_index(std::size_t idx) const noexcept {
    int bucket_idx = static_cast<int>(idx / sub_bucket_half_count_) - 1;
    std::uint32_t sub_idx = static_cast<std::uint32_t>(idx % sub_bucket_half_count_) + sub_bucket_half_count_;
    if (bucket_idx < 0) {
        sub_idx -= sub_bucket_half_count_;
        bucket_idx = 0;
    }
    return static_cast<std::uint64_t>(sub_idx) << (bucket_idx + unit_magnitude_);
}

void HdrHistogram::record_us(std::uint64_t value_us) {
    const std::uint64_t clamped = std::clamp(value_us, lowest_, highest_);
    const std::size_t idx = counts_index_for(clamped);
    ++counts_[idx];
    ++total_count_;
    if (clamped < min_val_) min_val_ = clamped;
    if (clamped > max_val_) max_val_ = clamped;
    sum_us_ += static_cast<long double>(clamped);
}

void HdrHistogram::record_ms(double value_ms) {
    if (value_ms < 0.0) return;
    const std::uint64_t us = static_cast<std::uint64_t>(std::llround(value_ms * 1000.0));
    record_us(std::max<std::uint64_t>(lowest_, us));
}

double HdrHistogram::percentile_ms(double percentile) const noexcept {
    if (total_count_ == 0) return 0.0;
    const double p = std::clamp(percentile, 0.0, 100.0);
    const std::uint64_t target = std::max<std::uint64_t>(
        1, static_cast<std::uint64_t>(std::ceil((p / 100.0) * static_cast<double>(total_count_))));
    std::uint64_t running = 0;
    for (std::size_t i = 0; i < counts_.size(); ++i) {
        if (counts_[i] == 0) continue;
        running += counts_[i];
        if (running >= target) {
            return static_cast<double>(value_from_index(i)) / 1000.0;
        }
    }
    return static_cast<double>(max_val_) / 1000.0;
}

double HdrHistogram::min_ms() const noexcept {
    return total_count_ == 0 ? 0.0 : static_cast<double>(min_val_) / 1000.0;
}

double HdrHistogram::max_ms() const noexcept {
    return total_count_ == 0 ? 0.0 : static_cast<double>(max_val_) / 1000.0;
}

double HdrHistogram::mean_ms() const noexcept {
    return total_count_ == 0
               ? 0.0
               : static_cast<double>(sum_us_ / static_cast<long double>(total_count_)) / 1000.0;
}

void HdrHistogram::merge_from(const HdrHistogram& other) {
    if (counts_.size() != other.counts_.size()) return;
    for (std::size_t i = 0; i < counts_.size(); ++i) {
        counts_[i] += other.counts_[i];
    }
    total_count_ += other.total_count_;
    if (other.total_count_ > 0) {
        if (other.min_val_ < min_val_) min_val_ = other.min_val_;
        if (other.max_val_ > max_val_) max_val_ = other.max_val_;
        sum_us_ += other.sum_us_;
    }
}

EndpointLatencyTracker::EndpointLatencyTracker(std::int64_t window_seconds)
    : window_seconds_(window_seconds > 0 ? window_seconds : 60) {}

void EndpointLatencyTracker::observe(std::int64_t timestamp_sec,
                                     std::string_view service,
                                     std::string_view route,
                                     double latency_ms) {
    if (latency_ms < 0.0) return;
    const std::string key = make_ep_key(service, route);
    overall_[key].record_ms(latency_ms);
    if (timestamp_sec > 0) {
        const std::int64_t win_start = timestamp_sec - (timestamp_sec % window_seconds_);
        slices_[key][win_start].record_ms(latency_ms);
    }
}

std::vector<EndpointLatencySummary> EndpointLatencyTracker::summaries() const {
    std::vector<EndpointLatencySummary> out;
    out.reserve(overall_.size());
    for (const auto& [key, h] : overall_) {
        const std::size_t sep = key.find('|');
        EndpointLatencySummary s;
        s.service = key.substr(0, sep);
        s.route = key.substr(sep + 1);
        s.count = h.total_count();
        s.p50_ms = h.percentile_ms(50.0);
        s.p95_ms = h.percentile_ms(95.0);
        s.p99_ms = h.percentile_ms(99.0);
        s.p999_ms = h.percentile_ms(99.9);
        s.max_ms = h.max_ms();
        s.mean_ms = h.mean_ms();
        out.push_back(std::move(s));
    }
    std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
        return a.p99_ms > b.p99_ms;
    });
    return out;
}

EndpointLatencySummary EndpointLatencyTracker::query_slice(std::string_view service,
                                                           std::string_view route,
                                                           std::int64_t start_ts,
                                                           std::int64_t end_ts) const {
    EndpointLatencySummary res;
    res.service = std::string(service);
    res.route = std::string(route);
    const std::string key = make_ep_key(service, route);
    auto it = slices_.find(key);
    if (it == slices_.end()) return res;

    HdrHistogram merged;
    const std::int64_t aligned_start = start_ts - (start_ts % window_seconds_);
    for (auto wit = it->second.lower_bound(aligned_start);
         wit != it->second.end() && wit->first <= end_ts;
         ++wit) {
        merged.merge_from(wit->second);
    }
    res.count = merged.total_count();
    res.p50_ms = merged.percentile_ms(50.0);
    res.p95_ms = merged.percentile_ms(95.0);
    res.p99_ms = merged.percentile_ms(99.0);
    res.p999_ms = merged.percentile_ms(99.9);
    res.max_ms = merged.max_ms();
    res.mean_ms = merged.mean_ms();
    return res;
}

void EndpointLatencyTracker::merge_from(const EndpointLatencyTracker& other) {
    for (const auto& [key, h] : other.overall_) {
        overall_[key].merge_from(h);
    }
    for (const auto& [key, win_map] : other.slices_) {
        auto& dst_map = slices_[key];
        for (const auto& [win_ts, h] : win_map) {
            dst_map[win_ts].merge_from(h);
        }
    }
}

}  // namespace log_engine
