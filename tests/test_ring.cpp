#include <array>
#include <atomic>
#include <cstdint>
#include <thread>

#include "pqfirmware/descriptor.hpp"
#include "pqfirmware/ring.hpp"
#include "test_support.hpp"

namespace {

using pqfirmware::Descriptor;
using pqfirmware::RingResult;
using pqfirmware::SlotCodec;
using pqfirmware::SpscRing;

template <std::size_t Words>
void zero_storage(std::array<std::atomic<std::uint32_t>, Words>& storage) {
  for (auto& word : storage) {
    word.store(0U, std::memory_order_relaxed);
  }
}

Descriptor make_descriptor(std::uint32_t sequence) {
  Descriptor descriptor{};
  descriptor.sequence = sequence;
  descriptor.opcode = 16U;
  descriptor.input_len = 4U;
  descriptor.output_len = 4U;
  descriptor.input_addr = 0U;
  descriptor.output_addr = 4U;
  return descriptor;
}

}  // namespace

void test_ring_fifo_wrap() {
  std::array<std::atomic<std::uint32_t>, 4U * SlotCodec<std::uint32_t>::kWords> storage{};
  zero_storage(storage);
  SpscRing<std::uint32_t, 4U> ring(storage.data());
  CHECK(ring.capacity() == 3U);
  CHECK(ring.empty());
  CHECK(!ring.full());

  // Long wrap run: every push/pop pair reuses slots in turn.
  for (std::uint32_t cycle = 0U; cycle < 100U; ++cycle) {
    CHECK(ring.push(cycle) == RingResult::kOk);
    std::uint32_t value = 0U;
    CHECK(ring.pop(value) == RingResult::kOk);
    CHECK(value == cycle);
  }
  CHECK(ring.empty());
}

void test_ring_full_empty() {
  std::array<std::atomic<std::uint32_t>, 4U * SlotCodec<std::uint32_t>::kWords> storage{};
  zero_storage(storage);
  SpscRing<std::uint32_t, 4U> ring(storage.data());

  CHECK(ring.push(1U) == RingResult::kOk);
  CHECK(ring.push(2U) == RingResult::kOk);
  CHECK(ring.push(3U) == RingResult::kOk);
  CHECK(ring.full());
  CHECK(ring.size() == 3U);
  CHECK(ring.push(4U) == RingResult::kFull);

  std::uint32_t value = 0U;
  CHECK(ring.pop(value) == RingResult::kOk);
  CHECK(value == 1U);
  CHECK(!ring.full());
  CHECK(ring.push(4U) == RingResult::kOk);

  CHECK(ring.pop(value) == RingResult::kOk);
  CHECK(value == 2U);
  CHECK(ring.pop(value) == RingResult::kOk);
  CHECK(value == 3U);
  CHECK(ring.pop(value) == RingResult::kOk);
  CHECK(value == 4U);
  CHECK(ring.pop(value) == RingResult::kEmpty);
  CHECK(ring.empty());

  // Producer-side flush is not a thing: discard_all is consumer-side.
  CHECK(ring.push(5U) == RingResult::kOk);
  CHECK(ring.push(6U) == RingResult::kOk);
  CHECK(ring.discard_all() == 2U);
  CHECK(ring.empty());
}

void test_ring_crc_rejection() {
  std::array<std::atomic<std::uint32_t>, 4U * SlotCodec<Descriptor>::kWords> storage{};
  zero_storage(storage);
  SpscRing<Descriptor, 4U> ring(storage.data());

  const Descriptor descriptor = make_descriptor(1U);
  CHECK(ring.push(descriptor) == RingResult::kOk);

  // Torn write: one slot word changes after the slot was published.
  storage[2U].store(0xDEADBEEFU, std::memory_order_relaxed);
  Descriptor out{};
  CHECK(ring.pop(out) == RingResult::kCorrupt);
  CHECK(ring.pop(out) == RingResult::kCorrupt);  // head did not advance
  CHECK(ring.discard_head());
  CHECK(ring.pop(out) == RingResult::kEmpty);

  // The ring stays usable after the corrupt slot is discarded.
  CHECK(ring.push(descriptor) == RingResult::kOk);
  CHECK(ring.pop(out) == RingResult::kOk);
  CHECK(out.sequence == descriptor.sequence);
  CHECK(out.input_len == descriptor.input_len);
}

void test_ring_spsc_stress() {
  constexpr std::uint32_t kItems = 5000U;
  std::array<std::atomic<std::uint32_t>, 8U * SlotCodec<std::uint32_t>::kWords> storage{};
  zero_storage(storage);
  SpscRing<std::uint32_t, 8U> ring(storage.data());

  std::uint32_t order_failures = 0U;
  std::thread producer([&ring] {
    for (std::uint32_t value = 0U; value < kItems; ++value) {
      while (ring.push(value) == RingResult::kFull) {
      }
    }
  });
  std::thread consumer([&ring, &order_failures] {
    std::uint32_t expected = 0U;
    while (expected < kItems) {
      std::uint32_t value = 0U;
      if (ring.pop(value) == RingResult::kOk) {
        if (value != expected) {
          ++order_failures;
        }
        ++expected;
      }
    }
  });
  producer.join();
  consumer.join();

  CHECK(order_failures == 0U);
  CHECK(ring.empty());
}
