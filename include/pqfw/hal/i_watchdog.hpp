#ifndef PQFW_HAL_I_WATCHDOG_HPP
#define PQFW_HAL_I_WATCHDOG_HPP

// Windowed watchdog contract.
//
// A kick outside [window_min, window_max] is a violation: kicking too early is
// as suspicious as kicking too late, because it can indicate a skipped code
// path.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

class IWatchdog {
 public:
  IWatchdog() = default;
  IWatchdog(const IWatchdog&) = delete;
  IWatchdog& operator=(const IWatchdog&) = delete;
  IWatchdog(IWatchdog&&) = delete;
  IWatchdog& operator=(IWatchdog&&) = delete;

  [[nodiscard]] virtual Result<void> configure(u32 window_min_ms,
                                              u32 window_max_ms) noexcept = 0;
  [[nodiscard]] virtual Result<void> kick() noexcept = 0;
  [[nodiscard]] virtual bool expired() const noexcept = 0;
  [[nodiscard]] virtual u32 kicks() const noexcept = 0;

 protected:
  ~IWatchdog() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_WATCHDOG_HPP
