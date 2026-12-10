#pragma once

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace log_engine {

/**
 * @brief Compressed Roaring Bitmap for 32-bit document/log-line IDs.
 *
 * Partitions 32-bit IDs into 16-bit high keys and 16-bit low containers:
 * - ArrayContainer: sorted uint16_t list (<= 4096 elements)
 * - BitsetContainer: 1024 x uint64_t (8 KB) for dense chunks (> 4096 elements)
 * - RunContainer: RLE (start, len_minus_1) pairs for contiguous sequences
 */
class RoaringBitmap {
public:
    struct Run {
        std::uint16_t start = 0;
        std::uint16_t len_minus_1 = 0;  // actual run length = len_minus_1 + 1
    };

    RoaringBitmap() = default;

    void add(std::uint32_t value);
    [[nodiscard]] bool contains(std::uint32_t value) const noexcept;
    [[nodiscard]] std::uint64_t cardinality() const noexcept;
    [[nodiscard]] bool empty() const noexcept { return chunks_.empty(); }

    /**
     * @brief Compress containers into RunContainers whenever RLE uses fewer bytes.
     */
    void run_optimize();

    /**
     * @brief Approximate RAM usage of this bitmap in bytes.
     */
    [[nodiscard]] std::size_t memory_bytes() const noexcept;

    [[nodiscard]] RoaringBitmap intersect(const RoaringBitmap& other) const;
    [[nodiscard]] RoaringBitmap unite(const RoaringBitmap& other) const;

    [[nodiscard]] RoaringBitmap operator&(const RoaringBitmap& other) const {
        return intersect(other);
    }
    [[nodiscard]] RoaringBitmap operator|(const RoaringBitmap& other) const {
        return unite(other);
    }

    /**
     * @brief Extract up to `limit` document IDs in ascending order (0 = unlimited).
     */
    [[nodiscard]] std::vector<std::uint32_t> to_vector(std::size_t limit = 0) const;

    /**
     * @brief Stream all document IDs in ascending order without allocating a vector.
     */
    template <typename Fn>
    void for_each(Fn&& fn) const {
        for (const auto& ch : chunks_) {
            if (const auto* a = std::get_if<ArrayContainer>(&ch.container)) {
                for (std::uint16_t v : a->values) {
                    fn((static_cast<std::uint32_t>(ch.high) << 16) | v);
                }
            } else if (const auto* b = std::get_if<BitsetContainer>(&ch.container)) {
                for (std::size_t w = 0; w < kBitsetWords; ++w) {
                    std::uint64_t word = b->words[w];
                    while (word) {
                        const int tz = std::countr_zero(word);
                        fn((static_cast<std::uint32_t>(ch.high) << 16) |
                           static_cast<std::uint16_t>(w * 64 + tz));
                        word &= (word - 1);
                    }
                }
            } else if (const auto* r = std::get_if<RunContainer>(&ch.container)) {
                for (const auto& run : r->runs) {
                    for (std::uint32_t d = 0; d <= run.len_minus_1; ++d) {
                        fn((static_cast<std::uint32_t>(ch.high) << 16) |
                           static_cast<std::uint16_t>(run.start + d));
                    }
                }
            }
        }
    }

    [[nodiscard]] std::size_t chunk_count() const noexcept { return chunks_.size(); }

private:
    static constexpr std::size_t kArrayMaxSize = 4096;
    static constexpr std::size_t kBitsetWords = 1024;

    struct ArrayContainer {
        std::vector<std::uint16_t> values;
    };

    struct BitsetContainer {
        std::vector<std::uint64_t> words;  // size == 1024
        std::uint32_t cardinality = 0;
    };

    struct RunContainer {
        std::vector<Run> runs;
        std::uint32_t cardinality = 0;
    };

    using Container = std::variant<ArrayContainer, BitsetContainer, RunContainer>;

    struct Chunk {
        std::uint16_t high = 0;
        Container container;
    };

    static std::uint32_t container_cardinality(const Container& c) noexcept;
    static bool container_contains(const Container& c, std::uint16_t low) noexcept;
    static void container_add(Container& c, std::uint16_t low);
    static void container_append_to_vec(const Container& c, std::uint16_t high,
                                        std::vector<std::uint32_t>& out, std::size_t limit);
    static Container intersect_containers(const Container& a, const Container& b);
    static Container unite_containers(const Container& a, const Container& b);
    static void optimize_container(Container& c);

    std::vector<Chunk> chunks_;
};

}  // namespace log_engine
