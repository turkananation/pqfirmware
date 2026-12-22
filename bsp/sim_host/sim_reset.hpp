#ifndef PQFW_BSP_SIM_HOST_SIM_RESET_HPP
#define PQFW_BSP_SIM_HOST_SIM_RESET_HPP

// Reset cause and request recorder.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_reset.hpp"

namespace pqfw {
namespace bsp {

class SimReset final : public hal::IReset {
 public:
  explicit SimReset(hal::ResetCause cause = hal::ResetCause::kPowerOn) noexcept
      : cause_(cause), system_reset_requested_(false),
        zeroize_reset_requested_(false) {}

  [[nodiscard]] hal::ResetCause cause() const noexcept override { return cause_; }
  void clear_cause() noexcept override { cause_ = hal::ResetCause::kUnknown; }

  [[nodiscard]] Result<void> request_system_reset() noexcept override {
    system_reset_requested_ = true;
    return {};
  }

  [[nodiscard]] Result<void> request_zeroize_reset() noexcept override {
    zeroize_reset_requested_ = true;
    system_reset_requested_ = true;
    return {};
  }

  [[nodiscard]] bool system_reset_requested() const noexcept {
    return system_reset_requested_;
  }
  [[nodiscard]] bool zeroize_reset_requested() const noexcept {
    return zeroize_reset_requested_;
  }
  void set_cause(hal::ResetCause cause) noexcept { cause_ = cause; }

 private:
  hal::ResetCause cause_;
  bool system_reset_requested_;
  bool zeroize_reset_requested_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_RESET_HPP
