#ifndef PQFW_BSP_SIM_HOST_SIM_CLOCK_HPP
#define PQFW_BSP_SIM_HOST_SIM_CLOCK_HPP

// Monotonic simulated clock: the test advances it explicitly, so no timing
// or wall-clock dependency enters the firmware tests.

#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_clock.hpp"

namespace pqfw {
namespace bsp {

class SimClock final : public hal::IClock {
 public:
  explicit SimClock(u32 ticks_per_second = 1000000U) noexcept
      : ticks_(0U), ticks_per_second_(ticks_per_second) {}

  [[nodiscard]] u64 now_ticks() const noexcept override { return ticks_; }
  [[nodiscard]] u32 ticks_per_second() const noexcept override {
    return ticks_per_second_;
  }

  void advance(u64 ticks) noexcept {
    const u64 next = ticks_ + ticks;
    ticks_ = (next < ticks_) ? 0xFFFFFFFFFFFFFFFFU : next;
  }
  void set(u64 ticks) noexcept { ticks_ = ticks; }

 private:
  u64 ticks_;
  u32 ticks_per_second_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_CLOCK_HPP
