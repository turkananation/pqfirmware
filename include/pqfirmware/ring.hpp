#ifndef PQFirmware_RING_HPP
#define PQFirmware_RING_HPP

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "pqfirmware/crc32c.hpp"
#include "pqfirmware/descriptor.hpp"

namespace pqfirmware {

// Ring-slot codec. A ring stores a value as its sequence of 32-bit ABI words;
// only the types with an explicit codec can be used, so no type punning or
// object-representation copy is needed.
template <typename T>
struct SlotCodec;

// Single-word values are used by the ring unit tests and by simple doorbells.
template <>
struct SlotCodec<std::uint32_t> {
  static constexpr std::size_t kWords = 1U;

  static void encode(std::uint32_t value,
                     std::array<std::uint32_t, kWords>& words) noexcept {
    words[0] = value;
  }

  static void decode(const std::array<std::uint32_t, kWords>& words,
                     std::uint32_t& value) noexcept {
    value = words[0];
  }
};

template <>
struct SlotCodec<Descriptor> {
  static constexpr std::size_t kWords =
      static_cast<std::size_t>(hal_regs::kDescriptorSlotWords);

  static void encode(const Descriptor& value,
                     std::array<std::uint32_t, kWords>& words) noexcept {
    words = encode_descriptor(value);
  }

  static void decode(const std::array<std::uint32_t, kWords>& words,
                     Descriptor& value) noexcept {
    value = decode_descriptor(words);
  }
};

template <>
struct SlotCodec<Completion> {
  static constexpr std::size_t kWords =
      static_cast<std::size_t>(hal_regs::kCompletionSlotWords);

  static void encode(const Completion& value,
                     std::array<std::uint32_t, kWords>& words) noexcept {
    words = encode_completion(value);
  }

  static void decode(const std::array<std::uint32_t, kWords>& words,
                     Completion& value) noexcept {
    value = decode_completion(words);
  }
};

enum class RingResult : std::uint8_t {
  kOk = 0,
  kEmpty = 1,
  kFull = 2,
  kCorrupt = 3,  // per-slot CRC-32C mismatch (torn write or bit flip)
};

// Fixed-capacity single-producer/single-consumer ring with a CRC-32C
// side-band per slot.
//
// Geometry: `Capacity` slots hold at most `Capacity - 1` entries; one slot
// distinguishes full from empty. This matches the pqforge_hal DescriptorRing.
//
// Storage: the slot words are supplied by the caller (the host simulation uses
// the MMIO window at the generated ring offsets) and are accessed atomically.
// The CRC side-band models per-slot integrity bits next to the ring RAM: the
// 32-byte ABI descriptor has no CRC word, so the checksum cannot live inside
// the slot without changing the ABI.
//
// Memory ordering (documented acquire/release protocol):
// - push (one producer): `tail_` is producer-owned and loaded relaxed. `head_`
//   is loaded acquire, pairing with the consumer's release store, so a freed
//   slot is safe to overwrite and the consumer's reads happen-before it.
//   Slot words and CRC are stored relaxed, then `tail_` is stored release to
//   publish them.
// - pop (one consumer): `head_` is consumer-owned and loaded relaxed. `tail_`
//   is loaded acquire, pairing with the producer's release, so the published
//   slot contents are visible. Slot words are loaded relaxed after that. On
//   success `head_` is stored release, handing the slot back to the producer.
// - A corrupt slot is not consumed by pop(); the caller decides whether to
//   discard it with discard_head() (the command router does, after latching a
//   fault, so the ring cannot wedge).
template <typename T, std::size_t Capacity>
class SpscRing {
 public:
  static_assert(Capacity >= 2U, "ring needs at least two slots");
  static_assert(Capacity <= 0xFFFFU, "ring indices must stay 16-bit addressable");

  using Codec = SlotCodec<T>;
  static constexpr std::size_t kWords = Codec::kWords;

  // `storage` must point to Capacity * kWords zero-initialized 32-bit words,
  // 4-byte aligned, that outlive the ring.
  explicit SpscRing(std::atomic<std::uint32_t>* storage) noexcept : storage_(storage) {
    for (std::size_t slot = 0U; slot < Capacity; ++slot) {
      crc_[slot].store(0U, std::memory_order_relaxed);
    }
  }

  SpscRing(const SpscRing&) = delete;
  SpscRing& operator=(const SpscRing&) = delete;
  SpscRing(SpscRing&&) = delete;
  SpscRing& operator=(SpscRing&&) = delete;
  ~SpscRing() = default;

  // Maximum number of queued entries.
  [[nodiscard]] static constexpr std::size_t capacity() noexcept { return Capacity - 1U; }

  // Number of queued entries. A snapshot when called concurrently.
  [[nodiscard]] std::size_t size() const noexcept {
    const std::size_t head = head_.load(std::memory_order_acquire);
    const std::size_t tail = tail_.load(std::memory_order_acquire);
    if (tail >= head) {
      return tail - head;
    }
    return Capacity - (head - tail);
  }

  [[nodiscard]] bool empty() const noexcept {
    return head_.load(std::memory_order_acquire) == tail_.load(std::memory_order_acquire);
  }

  [[nodiscard]] bool full() const noexcept {
    return next_index(tail_.load(std::memory_order_acquire)) ==
           head_.load(std::memory_order_acquire);
  }

  // Producer side. Returns kFull when no slot is free.
  [[nodiscard]] RingResult push(const T& value) noexcept {
    const std::size_t tail = tail_.load(std::memory_order_relaxed);
    const std::size_t head = head_.load(std::memory_order_acquire);
    if (next_index(tail) == head) {
      return RingResult::kFull;
    }
    std::array<std::uint32_t, kWords> words{};
    Codec::encode(value, words);
    for (std::size_t word = 0U; word < kWords; ++word) {
      storage_[(tail * kWords) + word].store(words[word], std::memory_order_relaxed);
    }
    crc_[tail].store(crc32c_words(words.data(), kWords), std::memory_order_relaxed);
    tail_.store(next_index(tail), std::memory_order_release);
    return RingResult::kOk;
  }

  // Consumer side. Returns kCorrupt without consuming the slot when the
  // stored CRC-32C does not match the slot words.
  [[nodiscard]] RingResult pop(T& out) noexcept {
    const std::size_t head = head_.load(std::memory_order_relaxed);
    const std::size_t tail = tail_.load(std::memory_order_acquire);
    if (head == tail) {
      return RingResult::kEmpty;
    }
    std::array<std::uint32_t, kWords> words{};
    for (std::size_t word = 0U; word < kWords; ++word) {
      words[word] = storage_[(head * kWords) + word].load(std::memory_order_relaxed);
    }
    const std::uint32_t stored_crc = crc_[head].load(std::memory_order_relaxed);
    if (stored_crc != crc32c_words(words.data(), kWords)) {
      return RingResult::kCorrupt;
    }
    Codec::decode(words, out);
    head_.store(next_index(head), std::memory_order_release);
    return RingResult::kOk;
  }

  // Drops the slot at head without decoding it. Used after kCorrupt so the
  // ring cannot wedge. Returns false when the ring is empty.
  [[nodiscard]] bool discard_head() noexcept {
    const std::size_t head = head_.load(std::memory_order_relaxed);
    if (head == tail_.load(std::memory_order_acquire)) {
      return false;
    }
    head_.store(next_index(head), std::memory_order_release);
    return true;
  }

  // Consumer-side flush, bounded by Capacity. Returns the number of slots
  // discarded.
  [[nodiscard]] std::size_t discard_all() noexcept {
    std::size_t discarded = 0U;
    while (discarded < Capacity && discard_head()) {
      ++discarded;
    }
    return discarded;
  }

 private:
  [[nodiscard]] static constexpr std::size_t next_index(std::size_t index) noexcept {
    return index + 1U == Capacity ? 0U : index + 1U;
  }

  std::atomic<std::uint32_t>* storage_;
  std::array<std::atomic<std::uint32_t>, Capacity> crc_{};
  std::atomic<std::size_t> head_{0U};
  std::atomic<std::size_t> tail_{0U};
};

// Reconciled ring geometry from the generated pqforge_hal register contract.
inline constexpr std::size_t kH2dRingEntries =
    static_cast<std::size_t>(hal_regs::kH2dRingEntries);
inline constexpr std::size_t kD2hRingEntries =
    static_cast<std::size_t>(hal_regs::kD2hRingEntries);

static_assert(kH2dRingEntries * sizeof(Descriptor) == hal_regs::kH2dRingBytes,
              "H2D ring must be sized from the real 32-byte descriptor");
static_assert(kD2hRingEntries * sizeof(Completion) == hal_regs::kD2hRingBytes,
              "D2H ring must be sized from the real 16-byte completion");

using H2dRing = SpscRing<Descriptor, kH2dRingEntries>;
using D2hRing = SpscRing<Completion, kD2hRingEntries>;

}  // namespace pqfirmware

#endif  // PQFirmware_RING_HPP
