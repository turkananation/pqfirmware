#ifndef PQFW_PROTOCOL_REPLAY_WINDOW_HPP
#define PQFW_PROTOCOL_REPLAY_WINDOW_HPP

// Sliding 64-bit replay window.
//
// Bit 0 of the bitmap represents the highest accepted sequence; bit N
// represents highest - N. Sequences beyond the window are accepted and shift
// the bitmap; duplicates are rejected as replay; anything older than the
// window is rejected as too old. All operations are O(1) (no loops).

#include "pqfw/config.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace protocol {

class ReplayWindow {
 public:
  enum class Outcome : u8 {
    kAccepted = 0,
    kReplay = 1,
    kTooOld = 2,
    kInvalid = 3,
  };

  static constexpr u32 kBits = pqfw::kReplayWindowBits;

  explicit constexpr ReplayWindow(u64 initial_highest = 0U,
                                  bool initial_seen = false) noexcept
      : highest_(initial_highest), bitmap_(initial_seen ? 1U : 0U) {}

  [[nodiscard]] Outcome accept(u64 sequence) noexcept {
    if (sequence == 0U) {
      return Outcome::kInvalid;
    }
    if (sequence > highest_) {
      const u64 shift = sequence - highest_;
      if (shift >= static_cast<u64>(kBits)) {
        bitmap_ = 0U;
      } else {
        bitmap_ <<= static_cast<u32>(shift);
      }
      bitmap_ |= 1U;
      highest_ = sequence;
      return Outcome::kAccepted;
    }
    const u64 distance = highest_ - sequence;
    if (distance >= static_cast<u64>(kBits)) {
      return Outcome::kTooOld;
    }
    const u64 mask = 1ULL << static_cast<u32>(distance);
    if ((bitmap_ & mask) != 0U) {
      return Outcome::kReplay;
    }
    bitmap_ |= mask;
    return Outcome::kAccepted;
  }

  [[nodiscard]] constexpr bool is_seen(u64 sequence) const noexcept {
    if (sequence == 0U || sequence > highest_) {
      return false;
    }
    const u64 distance = highest_ - sequence;
    if (distance >= static_cast<u64>(kBits)) {
      return false;
    }
    return (bitmap_ & (1ULL << static_cast<u32>(distance))) != 0U;
  }

  [[nodiscard]] constexpr u64 highest() const noexcept { return highest_; }
  [[nodiscard]] constexpr u64 bitmap() const noexcept { return bitmap_; }

 private:
  u64 highest_;
  u64 bitmap_;
};

static_assert(ReplayWindow::kBits == 64U, "replay window is one 64-bit word");

}  // namespace protocol
}  // namespace pqfw

#endif  // PQFW_PROTOCOL_REPLAY_WINDOW_HPP
