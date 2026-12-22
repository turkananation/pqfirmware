#ifndef PQFW_HAL_I_RESET_HPP
#define PQFW_HAL_I_RESET_HPP

// Reset cause and reset request contract.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

enum class ResetCause : u8 {
  kPowerOn = 0,
  kExternal = 1,
  kWatchdog = 2,
  kSoftware = 3,
  kTamper = 4,
  kFault = 5,
  kUnknown = 6,
};

class IReset {
 public:
  IReset() = default;
  IReset(const IReset&) = delete;
  IReset& operator=(const IReset&) = delete;
  IReset(IReset&&) = delete;
  IReset& operator=(IReset&&) = delete;

  [[nodiscard]] virtual ResetCause cause() const noexcept = 0;
  virtual void clear_cause() noexcept = 0;
  [[nodiscard]] virtual Result<void> request_system_reset() noexcept = 0;
  // Requests a cryptographic zeroize before the reset is released.
  [[nodiscard]] virtual Result<void> request_zeroize_reset() noexcept = 0;

 protected:
  ~IReset() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_RESET_HPP
