#include "log_engine/roaring_bitmap.hpp"

#include <algorithm>
#include <bit>

namespace log_engine {

namespace {

inline std::uint16_t high16(std::uint32_t v) noexcept {
    return static_cast<std::uint16_t>(v >> 16);
}

inline std::uint16_t low16(std::uint32_t v) noexcept {
    return static_cast<std::uint16_t>(v & 0xFFFFU);
}

inline std::uint32_t combine_u32(std::uint16_t hi, std::uint16_t lo) noexcept {
    return (static_cast<std::uint32_t>(hi) << 16) | static_cast<std::uint32_t>(lo);
}

template <typename Fn>
void for_each_in_container(const std::variant<
                               struct RoaringBitmap_Dummy>&) = delete;

}  // namespace

std::uint32_t RoaringBitmap::container_cardinality(const Container& c) noexcept {
    if (const auto* a = std::get_if<ArrayContainer>(&c)) {
        return static_cast<std::uint32_t>(a->values.size());
    }
    if (const auto* b = std::get_if<BitsetContainer>(&c)) {
        return b->cardinality;
    }
    const auto* r = std::get_if<RunContainer>(&c);
    return r ? r->cardinality : 0;
}

bool RoaringBitmap::container_contains(const Container& c, std::uint16_t low) noexcept {
    if (const auto* a = std::get_if<ArrayContainer>(&c)) {
        return std::binary_search(a->values.begin(), a->values.end(), low);
    }
    if (const auto* b = std::get_if<BitsetContainer>(&c)) {
        const std::size_t w = low >> 6;
        const std::uint64_t mask = 1ULL << (low & 63U);
        return (b->words[w] & mask) != 0;
    }
    const auto* r = std::get_if<RunContainer>(&c);
    if (!r || r->runs.empty()) return false;
    auto it = std::upper_bound(
        r->runs.begin(), r->runs.end(), low,
        [](std::uint16_t val, const Run& run) { return val < run.start; });
    if (it == r->runs.begin()) return false;
    --it;
    const std::uint32_t end = static_cast<std::uint32_t>(it->start) + it->len_minus_1;
    return static_cast<std::uint32_t>(low) <= end;
}

void RoaringBitmap::container_add(Container& c, std::uint16_t low) {
    if (auto* a = std::get_if<ArrayContainer>(&c)) {
        if (!a->values.empty() && low > a->values.back()) {
            if (a->values.size() < kArrayMaxSize) {
                a->values.push_back(low);
                return;
            }
        } else {
            auto it = std::lower_bound(a->values.begin(), a->values.end(), low);
            if (it != a->values.end() && *it == low) {
                return;
            }
            if (a->values.size() < kArrayMaxSize) {
                a->values.insert(it, low);
                return;
            }
        }
        // Convert ArrayContainer -> BitsetContainer
        BitsetContainer bc;
        bc.words.assign(kBitsetWords, 0ULL);
        for (std::uint16_t v : a->values) {
            bc.words[v >> 6] |= (1ULL << (v & 63U));
        }
        bc.words[low >> 6] |= (1ULL << (low & 63U));
        bc.cardinality = static_cast<std::uint32_t>(a->values.size() + 1);
        c = std::move(bc);
        return;
    }

    if (auto* b = std::get_if<BitsetContainer>(&c)) {
        const std::size_t w = low >> 6;
        const std::uint64_t mask = 1ULL << (low & 63U);
        if ((b->words[w] & mask) == 0) {
            b->words[w] |= mask;
            ++b->cardinality;
        }
        return;
    }

    if (auto* r = std::get_if<RunContainer>(&c)) {
        // Fast path: extend last run or append new run
        if (!r->runs.empty()) {
            Run& back = r->runs.back();
            const std::uint32_t back_end = static_cast<std::uint32_t>(back.start) + back.len_minus_1;
            if (low >= back.start && static_cast<std::uint32_t>(low) <= back_end) {
                return;  // already present in last run
            }
            if (static_cast<std::uint32_t>(low) == back_end + 1) {
                ++back.len_minus_1;
                ++r->cardinality;
                return;
            }
            if (static_cast<std::uint32_t>(low) > back_end + 1) {
                r->runs.push_back(Run{low, 0});
                ++r->cardinality;
                return;
            }
        } else {
            r->runs.push_back(Run{low, 0});
            r->cardinality = 1;
            return;
        }

        // General insert into RunContainer: convert to Array/Bitset and re-add
        if (container_contains(c, low)) return;
        if (r->cardinality < kArrayMaxSize) {
            ArrayContainer ac;
            ac.values.reserve(r->cardinality + 1);
            for (const auto& run : r->runs) {
                for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                    ac.values.push_back(static_cast<std::uint16_t>(run.start + d));
                }
            }
            c = std::move(ac);
            container_add(c, low);
        } else {
            BitsetContainer bc;
            bc.words.assign(kBitsetWords, 0ULL);
            for (const auto& run : r->runs) {
                for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                    const std::uint16_t v = static_cast<std::uint16_t>(run.start + d);
                    bc.words[v >> 6] |= (1ULL << (v & 63U));
                }
            }
            bc.cardinality = r->cardinality;
            c = std::move(bc);
            container_add(c, low);
        }
    }
}

void RoaringBitmap::add(std::uint32_t value) {
    const std::uint16_t hi = high16(value);
    const std::uint16_t lo = low16(value);

    // O(1) fast path for monotonic log line IDs
    if (!chunks_.empty() && chunks_.back().high == hi) {
        container_add(chunks_.back().container, lo);
        return;
    }
    if (chunks_.empty() || hi > chunks_.back().high) {
        ArrayContainer ac;
        ac.values.push_back(lo);
        chunks_.push_back(Chunk{hi, std::move(ac)});
        return;
    }

    auto it = std::lower_bound(
        chunks_.begin(), chunks_.end(), hi,
        [](const Chunk& ch, std::uint16_t key) { return ch.high < key; });
    if (it != chunks_.end() && it->high == hi) {
        container_add(it->container, lo);
    } else {
        ArrayContainer ac;
        ac.values.push_back(lo);
        chunks_.insert(it, Chunk{hi, std::move(ac)});
    }
}

bool RoaringBitmap::contains(std::uint32_t value) const noexcept {
    const std::uint16_t hi = high16(value);
    const std::uint16_t lo = low16(value);
    auto it = std::lower_bound(
        chunks_.begin(), chunks_.end(), hi,
        [](const Chunk& ch, std::uint16_t key) { return ch.high < key; });
    if (it == chunks_.end() || it->high != hi) {
        return false;
    }
    return container_contains(it->container, lo);
}

std::uint64_t RoaringBitmap::cardinality() const noexcept {
    std::uint64_t total = 0;
    for (const auto& ch : chunks_) {
        total += container_cardinality(ch.container);
    }
    return total;
}

void RoaringBitmap::optimize_container(Container& c) {
    if (const auto* a = std::get_if<ArrayContainer>(&c)) {
        if (a->values.size() < 2) return;
        std::size_t run_count = 1;
        for (std::size_t i = 1; i < a->values.size(); ++i) {
            if (a->values[i] != static_cast<std::uint16_t>(a->values[i - 1] + 1)) {
                ++run_count;
            }
        }
        // RunContainer saves space if 4 * run_count < 2 * values.size()
        if (run_count * 2 < a->values.size()) {
            RunContainer rc;
            rc.runs.reserve(run_count);
            rc.cardinality = static_cast<std::uint32_t>(a->values.size());
            std::uint16_t start = a->values[0];
            std::uint16_t len_m1 = 0;
            for (std::size_t i = 1; i < a->values.size(); ++i) {
                if (a->values[i] == static_cast<std::uint16_t>(start + len_m1 + 1)) {
                    ++len_m1;
                } else {
                    rc.runs.push_back(Run{start, len_m1});
                    start = a->values[i];
                    len_m1 = 0;
                }
            }
            rc.runs.push_back(Run{start, len_m1});
            c = std::move(rc);
        }
    } else if (const auto* b = std::get_if<BitsetContainer>(&c)) {
        // Count runs in bitset; if <= 2048 runs (<= 8KB), RunContainer is smaller!
        std::size_t run_count = 0;
        bool in_run = false;
        for (std::size_t w = 0; w < kBitsetWords; ++w) {
            const std::uint64_t word = b->words[w];
            if (word == 0) {
                in_run = false;
                continue;
            }
            if (word == ~0ULL) {
                if (!in_run) {
                    ++run_count;
                    in_run = true;
                }
                continue;
            }
            for (int bit = 0; bit < 64; ++bit) {
                const bool set = ((word >> bit) & 1ULL) != 0;
                if (set && !in_run) {
                    ++run_count;
                    in_run = true;
                } else if (!set) {
                    in_run = false;
                }
            }
        }
        if (run_count <= 2048) {
            RunContainer rc;
            rc.runs.reserve(run_count);
            rc.cardinality = b->cardinality;
            std::uint32_t cur_start = 0;
            std::uint32_t cur_len = 0;
            bool active = false;
            for (std::size_t w = 0; w < kBitsetWords; ++w) {
                const std::uint64_t word = b->words[w];
                if (word == 0) {
                    if (active) {
                        rc.runs.push_back(Run{static_cast<std::uint16_t>(cur_start),
                                              static_cast<std::uint16_t>(cur_len - 1)});
                        active = false;
                    }
                    continue;
                }
                if (word == ~0ULL) {
                    if (!active) {
                        cur_start = static_cast<std::uint32_t>(w * 64);
                        cur_len = 64;
                        active = true;
                    } else {
                        cur_len += 64;
                    }
                    continue;
                }
                for (int bit = 0; bit < 64; ++bit) {
                    const bool set = ((word >> bit) & 1ULL) != 0;
                    if (set) {
                        if (!active) {
                            cur_start = static_cast<std::uint32_t>(w * 64 + bit);
                            cur_len = 1;
                            active = true;
                        } else {
                            ++cur_len;
                        }
                    } else if (active) {
                        rc.runs.push_back(Run{static_cast<std::uint16_t>(cur_start),
                                              static_cast<std::uint16_t>(cur_len - 1)});
                        active = false;
                    }
                }
            }
            if (active) {
                rc.runs.push_back(Run{static_cast<std::uint16_t>(cur_start),
                                      static_cast<std::uint16_t>(cur_len - 1)});
            }
            c = std::move(rc);
        }
    }
}

void RoaringBitmap::run_optimize() {
    for (auto& ch : chunks_) {
        optimize_container(ch.container);
    }
}

std::size_t RoaringBitmap::memory_bytes() const noexcept {
    std::size_t bytes = sizeof(*this) + chunks_.capacity() * sizeof(Chunk);
    for (const auto& ch : chunks_) {
        if (const auto* a = std::get_if<ArrayContainer>(&ch.container)) {
            bytes += a->values.capacity() * sizeof(std::uint16_t);
        } else if (const auto* b = std::get_if<BitsetContainer>(&ch.container)) {
            bytes += b->words.capacity() * sizeof(std::uint64_t);
        } else if (const auto* r = std::get_if<RunContainer>(&ch.container)) {
            bytes += r->runs.capacity() * sizeof(Run);
        }
    }
    return bytes;
}

RoaringBitmap::Container RoaringBitmap::intersect_containers(const Container& a, const Container& b) {
    // Bitset & Bitset
    if (const auto* ba = std::get_if<BitsetContainer>(&a)) {
        if (const auto* bb = std::get_if<BitsetContainer>(&b)) {
            BitsetContainer res;
            res.words.resize(kBitsetWords);
            std::uint32_t card = 0;
            for (std::size_t w = 0; w < kBitsetWords; ++w) {
                const std::uint64_t v = ba->words[w] & bb->words[w];
                res.words[w] = v;
                if (v) card += static_cast<std::uint32_t>(std::popcount(v));
            }
            res.cardinality = card;
            if (card <= kArrayMaxSize) {
                ArrayContainer ac;
                ac.values.reserve(card);
                for (std::size_t w = 0; w < kBitsetWords; ++w) {
                    std::uint64_t word = res.words[w];
                    while (word) {
                        const int tz = std::countr_zero(word);
                        ac.values.push_back(static_cast<std::uint16_t>(w * 64 + tz));
                        word &= (word - 1);
                    }
                }
                return ac;
            }
            return res;
        }
    }

    // Array & Array
    if (const auto* aa = std::get_if<ArrayContainer>(&a)) {
        if (const auto* ab = std::get_if<ArrayContainer>(&b)) {
            ArrayContainer res;
            std::size_t i = 0, j = 0;
            while (i < aa->values.size() && j < ab->values.size()) {
                if (aa->values[i] < ab->values[j]) ++i;
                else if (ab->values[j] < aa->values[i]) ++j;
                else {
                    res.values.push_back(aa->values[i]);
                    ++i;
                    ++j;
                }
            }
            return res;
        }
    }

    // Run & Run
    if (const auto* ra = std::get_if<RunContainer>(&a)) {
        if (const auto* rb = std::get_if<RunContainer>(&b)) {
            RunContainer res;
            std::size_t i = 0, j = 0;
            while (i < ra->runs.size() && j < rb->runs.size()) {
                const std::uint32_t a_s = ra->runs[i].start;
                const std::uint32_t a_e = a_s + ra->runs[i].len_minus_1;
                const std::uint32_t b_s = rb->runs[j].start;
                const std::uint32_t b_e = b_s + rb->runs[j].len_minus_1;
                const std::uint32_t lo = std::max(a_s, b_s);
                const std::uint32_t hi = std::min(a_e, b_e);
                if (lo <= hi) {
                    const std::uint16_t lm1 = static_cast<std::uint16_t>(hi - lo);
                    res.runs.push_back(Run{static_cast<std::uint16_t>(lo), lm1});
                    res.cardinality += (hi - lo + 1);
                }
                if (a_e < b_e) ++i;
                else ++j;
            }
            return res;
        }
    }

    // Array & (Bitset or Run) -> iterate array and probe other
    if (const auto* aa = std::get_if<ArrayContainer>(&a)) {
        ArrayContainer res;
        for (std::uint16_t v : aa->values) {
            if (container_contains(b, v)) res.values.push_back(v);
        }
        return res;
    }
    if (const auto* ab = std::get_if<ArrayContainer>(&b)) {
        ArrayContainer res;
        for (std::uint16_t v : ab->values) {
            if (container_contains(a, v)) res.values.push_back(v);
        }
        return res;
    }

    // Run & Bitset -> iterate run intervals and probe bitset
    const auto* rc = std::get_if<RunContainer>(&a);
    const Container* other = &b;
    if (!rc) {
        rc = std::get_if<RunContainer>(&b);
        other = &a;
    }
    Container out = ArrayContainer{};
    if (rc) {
        for (const auto& run : rc->runs) {
            for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                const std::uint16_t v = static_cast<std::uint16_t>(run.start + d);
                if (container_contains(*other, v)) {
                    container_add(out, v);
                }
            }
        }
    }
    return out;
}

RoaringBitmap::Container RoaringBitmap::unite_containers(const Container& a, const Container& b) {
    // Convert/merge into Bitset if combined cardinality likely dense, else Array/Container
    if (const auto* ba = std::get_if<BitsetContainer>(&a)) {
        BitsetContainer res = *ba;
        if (const auto* bb = std::get_if<BitsetContainer>(&b)) {
            std::uint32_t card = 0;
            for (std::size_t w = 0; w < kBitsetWords; ++w) {
                res.words[w] |= bb->words[w];
                if (res.words[w]) card += static_cast<std::uint32_t>(std::popcount(res.words[w]));
            }
            res.cardinality = card;
            return res;
        }
        Container c = std::move(res);
        if (const auto* ab = std::get_if<ArrayContainer>(&b)) {
            for (std::uint16_t v : ab->values) container_add(c, v);
        } else if (const auto* rb = std::get_if<RunContainer>(&b)) {
            for (const auto& run : rb->runs) {
                for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                    container_add(c, static_cast<std::uint16_t>(run.start + d));
                }
            }
        }
        return c;
    }
    if (std::holds_alternative<BitsetContainer>(b)) {
        return unite_containers(b, a);
    }

    Container res = a;
    if (const auto* ab = std::get_if<ArrayContainer>(&b)) {
        for (std::uint16_t v : ab->values) container_add(res, v);
    } else if (const auto* rb = std::get_if<RunContainer>(&b)) {
        for (const auto& run : rb->runs) {
            for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                container_add(res, static_cast<std::uint16_t>(run.start + d));
            }
        }
    }
    return res;
}

RoaringBitmap RoaringBitmap::intersect(const RoaringBitmap& other) const {
    RoaringBitmap res;
    std::size_t i = 0, j = 0;
    while (i < chunks_.size() && j < other.chunks_.size()) {
        if (chunks_[i].high < other.chunks_[j].high) {
            ++i;
        } else if (other.chunks_[j].high < chunks_[i].high) {
            ++j;
        } else {
            Container c = intersect_containers(chunks_[i].container, other.chunks_[j].container);
            if (container_cardinality(c) > 0) {
                res.chunks_.push_back(Chunk{chunks_[i].high, std::move(c)});
            }
            ++i;
            ++j;
        }
    }
    return res;
}

RoaringBitmap RoaringBitmap::unite(const RoaringBitmap& other) const {
    RoaringBitmap res;
    std::size_t i = 0, j = 0;
    while (i < chunks_.size() && j < other.chunks_.size()) {
        if (chunks_[i].high < other.chunks_[j].high) {
            res.chunks_.push_back(chunks_[i++]);
        } else if (other.chunks_[j].high < chunks_[i].high) {
            res.chunks_.push_back(other.chunks_[j++]);
        } else {
            Container c = unite_containers(chunks_[i].container, other.chunks_[j].container);
            res.chunks_.push_back(Chunk{chunks_[i].high, std::move(c)});
            ++i;
            ++j;
        }
    }
    while (i < chunks_.size()) res.chunks_.push_back(chunks_[i++]);
    while (j < other.chunks_.size()) res.chunks_.push_back(other.chunks_[j++]);
    return res;
}

void RoaringBitmap::container_append_to_vec(const Container& c, std::uint16_t high,
                                            std::vector<std::uint32_t>& out, std::size_t limit) {
    if (const auto* a = std::get_if<ArrayContainer>(&c)) {
        for (std::uint16_t v : a->values) {
            if (limit > 0 && out.size() >= limit) return;
            out.push_back(combine_u32(high, v));
        }
    } else if (const auto* b = std::get_if<BitsetContainer>(&c)) {
        for (std::size_t w = 0; w < kBitsetWords; ++w) {
            std::uint64_t word = b->words[w];
            while (word) {
                if (limit > 0 && out.size() >= limit) return;
                const int tz = std::countr_zero(word);
                out.push_back(combine_u32(high, static_cast<std::uint16_t>(w * 64 + tz)));
                word &= (word - 1);
            }
        }
    } else if (const auto* r = std::get_if<RunContainer>(&c)) {
        for (const auto& run : r->runs) {
            for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                if (limit > 0 && out.size() >= limit) return;
                out.push_back(combine_u32(high, static_cast<std::uint16_t>(run.start + d)));
            }
        }
    }
}

std::vector<std::uint32_t> RoaringBitmap::to_vector(std::size_t limit) const {
    std::vector<std::uint32_t> out;
    const std::uint64_t card = cardinality();
    out.reserve(limit > 0 ? std::min<std::size_t>(limit, static_cast<std::size_t>(card))
                          : static_cast<std::size_t>(card));
    for (const auto& ch : chunks_) {
        container_append_to_vec(ch.container, ch.high, out, limit);
        if (limit > 0 && out.size() >= limit) break;
    }
    return out;
}

}  // namespace log_engine
