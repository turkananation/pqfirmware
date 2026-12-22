#ifndef PQFW_HAL_I_TAMPER_HPP
#define PQFW_HAL_I_TAMPER_HPP

// Tamper detect and response contract.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

enum class TamperSource : u32 {
  kNone = 0,
  kVoltage = 1U << 0U,
  kClock = 1U << 1U,
  kTemperature = 1U << 2U,
  kLight = 1U << 3U,
  kDebugPort = 1U << 4U,
  kSoftware = 1U << 5U,
};

constexpr u32 tamper_mask(TamperSource source) noexcept {
  return static_cast<u32>(source);
}

class ITamper {
 public:
  ITamper() = default;
  ITamper(const ITamper&) = delete;
  ITamper& operator=(const ITamper&) = delete;
  ITamper(ITamper&&) = delete;
  ITamper& operator=(ITamper&&) = delete;

  // Active tamper sources, as a bitmask of TamperSource values.
  [[nodiscard]] virtual u32 status() const noexcept = 0;
  [[nodiscard]] virtual Result<void> enable(u32 source_mask) noexcept = 0;
  // Clear is only honoured after zeroization completed.
  [[nodiscard]] virtual Result<void> clear(u32 source_mask, bool zeroize_done) noexcept = 0;

 protected:
  ~ITamper() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_TAMPER_HPP
