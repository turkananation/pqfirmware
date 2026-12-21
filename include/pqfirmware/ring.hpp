#ifndef PQFirmware_RING_HPP
#define PQFirmware_RING_HPP

#include <array>
#include <cstddef>

namespace pqfirmware {

// Fixed-capacity FIFO. No dynamic allocation, no exceptions, no hidden growth.
template <typename T, std::size_t Capacity>
class Ring {
 public:
  static_assert(Capacity > 1U, "ring needs at least two slots");

  Ring() = default;
  Ring(const Ring&) = delete;
  Ring& operator=(const Ring&) = delete;
  Ring(Ring&&) = delete;
  Ring& operator=(Ring&&) = delete;
  ~Ring() = default;

  [[nodiscard]] bool push(const T& value) noexcept {
    if (count_ == Capacity) {
      return false;
    }
    slots_[tail_] = value;
    tail_ = next(tail_);
    ++count_;
    return true;
  }

  [[nodiscard]] bool pop(T& out) noexcept {
    if (count_ == 0U) {
      return false;
    }
    out = slots_[head_];
    head_ = next(head_);
    --count_;
    return true;
  }

  [[nodiscard]] bool empty() const noexcept { return count_ == 0U; }
  [[nodiscard]] bool full() const noexcept { return count_ == Capacity; }
  [[nodiscard]] std::size_t size() const noexcept { return count_; }
  [[nodiscard]] static constexpr std::size_t capacity() noexcept { return Capacity; }

  void clear() noexcept {
    head_ = 0U;
    tail_ = 0U;
    count_ = 0U;
  }

 private:
  [[nodiscard]] static constexpr std::size_t next(std::size_t index) noexcept {
    return index + std::size_t{1} == Capacity ? 0U : index + std::size_t{1};
  }

  std::array<T, Capacity> slots_{};
  std::size_t head_ = 0U;
  std::size_t tail_ = 0U;
  std::size_t count_ = 0U;
};

}  // namespace pqfirmware

#endif  // PQFirmware_RING_HPP
