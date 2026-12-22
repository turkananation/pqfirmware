#ifndef PQFW_PROTOCOL_SPSC_RING_HPP
#define PQFW_PROTOCOL_SPSC_RING_HPP

// Fixed-capacity single-producer/single-consumer ring.
//
// One slot distinguishes full from empty, so capacity() == Capacity - 1.
// Indices are atomics with an acquire/release protocol:
//   push: tail is producer-owned (relaxed); head is acquire; store slot, then
//         publish tail with release.
//   pop:  head is consumer-owned (relaxed); tail is acquire; read slot, then
//         hand the slot back with a release store to head.
// No allocation, no locks, bounded operations only.

#include <array>
#include <atomic>

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace protocol {

template <typename T, usize Capacity>
class SpscRing {
 public:
  static_assert(Capacity >= 2U, "ring needs at least two slots");
  static_assert(Capacity <= 0xFFFFU, "ring indices must stay 16-bit addressable");

  SpscRing() noexcept : storage_{}, head_(0U), tail_(0U) {}

  SpscRing(const SpscRing&) = delete;
  SpscRing& operator=(const SpscRing&) = delete;
  SpscRing(SpscRing&&) = delete;
  SpscRing& operator=(SpscRing&&) = delete;
  ~SpscRing() = default;

  [[nodiscard]] static constexpr usize capacity() noexcept { return Capacity - 1U; }

  [[nodiscard]] bool push(const T& value) noexcept {
    const usize tail = tail_.load(std::memory_order_relaxed);
    const usize head = head_.load(std::memory_order_acquire);
    if (next(tail) == head) {
      return false;
    }
    storage_[tail] = value;
    tail_.store(next(tail), std::memory_order_release);
    return true;
  }

  [[nodiscard]] bool pop(T& out) noexcept {
    const usize head = head_.load(std::memory_order_relaxed);
    if (head == tail_.load(std::memory_order_acquire)) {
      return false;
    }
    out = storage_[head];
    head_.store(next(head), std::memory_order_release);
    return true;
  }

  [[nodiscard]] bool empty() const noexcept {
    return head_.load(std::memory_order_acquire) ==
           tail_.load(std::memory_order_acquire);
  }

  [[nodiscard]] bool full() const noexcept {
    return next(tail_.load(std::memory_order_acquire)) ==
           head_.load(std::memory_order_acquire);
  }

  [[nodiscard]] usize size() const noexcept {
    const usize head = head_.load(std::memory_order_acquire);
    const usize tail = tail_.load(std::memory_order_acquire);
    return (tail >= head) ? (tail - head) : (Capacity - (head - tail));
  }

  // Consumer-side drain, bounded by Capacity.
  void clear() noexcept {
    usize drained = 0U;
    T scratch{};
    while (drained < Capacity && pop(scratch)) {
      ++drained;
    }
  }

 private:
  [[nodiscard]] static constexpr usize next(usize index) noexcept {
    return (index + 1U == Capacity) ? 0U : (index + 1U);
  }

  std::array<T, Capacity> storage_;
  std::atomic<usize> head_;
  std::atomic<usize> tail_;
};

}  // namespace protocol
}  // namespace pqfw

#endif  // PQFW_PROTOCOL_SPSC_RING_HPP
