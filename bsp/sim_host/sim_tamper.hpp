#ifndef PQFW_BSP_SIM_HOST_SIM_TAMPER_HPP
#define PQFW_BSP_SIM_HOST_SIM_TAMPER_HPP

// Tamper source model. Test code injects sources; clearing requires a
// completed zeroization, mirroring the hardware policy.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_tamper.hpp"

namespace pqfw {
namespace bsp {

class SimTamper final : public hal::ITamper {
 public:
  SimTamper() noexcept : status_(0U), enabled_(0U) {}

  [[nodiscard]] u32 status() const noexcept override { return status_; }

  [[nodiscard]] Result<void> enable(u32 source_mask) noexcept override {
    if ((source_mask & ~all_sources()) != 0U) {
      return Error::kInvalidArgument;
    }
    enabled_ |= source_mask;
    return {};
  }

  [[nodiscard]] Result<void> clear(u32 source_mask,
                                   bool zeroize_done) noexcept override {
    if (!zeroize_done) {
      return Error::kInvalidState;
    }
    status_ &= ~source_mask;
    return {};
  }

  // Test control: inject an active tamper source.
  void inject(hal::TamperSource source) noexcept {
    status_ |= hal::tamper_mask(source);
  }

  [[nodiscard]] u32 enabled() const noexcept { return enabled_; }

 private:
  static constexpr u32 all_sources() noexcept {
    return hal::tamper_mask(hal::TamperSource::kVoltage) |
           hal::tamper_mask(hal::TamperSource::kClock) |
           hal::tamper_mask(hal::TamperSource::kTemperature) |
           hal::tamper_mask(hal::TamperSource::kLight) |
           hal::tamper_mask(hal::TamperSource::kDebugPort) |
           hal::tamper_mask(hal::TamperSource::kSoftware);
  }

  u32 status_;
  u32 enabled_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_TAMPER_HPP
