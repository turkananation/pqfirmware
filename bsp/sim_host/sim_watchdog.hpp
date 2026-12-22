#ifndef PQFW_BSP_SIM_HOST_SIM_WATCHDOG_HPP
#define PQFW_BSP_SIM_HOST_SIM_WATCHDOG_HPP

// Windowed watchdog model: a kick before the window opens or after it closes
// is a violation.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_watchdog.hpp"

namespace pqfw {
namespace bsp {

class SimWatchdog final : public hal::IWatchdog {
 public:
  SimWatchdog() noexcept
      : elapsed_ms_(0U), window_min_ms_(0U), window_max_ms_(0U), kicks_(0U),
        armed_(false), violation_(false) {}

  [[nodiscard]] Result<void> configure(u32 window_min_ms,
                                       u32 window_max_ms) noexcept override {
    if (window_max_ms == 0U || window_min_ms > window_max_ms) {
      return Error::kInvalidArgument;
    }
    window_min_ms_ = window_min_ms;
    window_max_ms_ = window_max_ms;
    elapsed_ms_ = 0U;
    armed_ = true;
    return {};
  }

  [[nodiscard]] Result<void> kick() noexcept override {
    if (!armed_) {
      return Error::kInvalidState;
    }
    if (elapsed_ms_ < window_min_ms_ || elapsed_ms_ > window_max_ms_) {
      violation_ = true;
      return Error::kPolicyDenied;
    }
    ++kicks_;
    elapsed_ms_ = 0U;
    return {};
  }

  [[nodiscard]] bool expired() const noexcept override {
    return armed_ && elapsed_ms_ > window_max_ms_;
  }

  [[nodiscard]] u32 kicks() const noexcept override { return kicks_; }

  // Test controls.
  void advance(u32 milliseconds) noexcept { elapsed_ms_ += milliseconds; }
  [[nodiscard]] bool violation() const noexcept { return violation_; }

 private:
  u32 elapsed_ms_;
  u32 window_min_ms_;
  u32 window_max_ms_;
  u32 kicks_;
  bool armed_;
  bool violation_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_WATCHDOG_HPP
