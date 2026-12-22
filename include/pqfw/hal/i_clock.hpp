#ifndef PQFW_HAL_I_CLOCK_HPP
#define PQFW_HAL_I_CLOCK_HPP

// Monotonic clock contract. The deadline helpers are non-virtual and use
// checked arithmetic so a wrap or overflow is reported, never ignored.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

class IClock {
 public:
  IClock() = default;
  IClock(const IClock&) = delete;
  IClock& operator=(const IClock&) = delete;
  IClock(IClock&&) = delete;
  IClock& operator=(IClock&&) = delete;

  [[nodiscard]] virtual u64 now_ticks() const noexcept = 0;
  [[nodiscard]] virtual u32 ticks_per_second() const noexcept = 0;

  // Deadline `milliseconds` in the future, or kOverflow when the tick count
  // would wrap.
  [[nodiscard]] Result<u64> deadline_after_ms(u32 milliseconds) const noexcept {
    u32 delta = 0U;
    if (mul_overflow32(milliseconds, ticks_per_second(), delta)) {
      return Error::kOverflow;
    }
    const u32 per_second_divisor = 1000U;
    const u64 now = now_ticks();
    const u64 ticks = now + static_cast<u64>(delta / per_second_divisor);
    if (ticks < now) {
      return Error::kOverflow;
    }
    return ticks;
  }

  [[nodiscard]] bool expired(u64 deadline) const noexcept {
    return now_ticks() >= deadline;
  }

 protected:
  ~IClock() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_CLOCK_HPP
