#ifndef PQFirmware_FAULT_HPP
#define PQFirmware_FAULT_HPP

#include <cstdint>

namespace pqfirmware {

// Sticky fault sources. The fault word is a bitmask: once a bit is latched it
// stays set until the fault latch is cleared, and clearing requires that
// key-vault zeroization was requested first.
//
// Schema version 1 of the pqforge_hal register map has no tamper, watchdog, or
// fault-injection registers. Those sources are therefore injected through the
// host-simulation control API, never through an invented MMIO offset.
enum class FaultCode : std::uint32_t {
  kNone = 0U,
  kDescriptorCrc = 1U << 0U,       // corrupt/torn descriptor slot (CRC mismatch)
  kDescriptorSequence = 1U << 1U,  // replayed or exhausted sequence number
  kCompletionRing = 1U << 2U,      // completion could not be posted
  kEngine = 1U << 3U,              // simulated engine failure
  kBus = 1U << 4U,                // register window access violation
  kTamper = 1U << 5U,             // injected tamper event (no MMIO register)
  kWatchdog = 1U << 6U,           // service-time watchdog expired (no MMIO register)
  kZeroize = 1U << 7U,            // zeroize path inconsistency
  kOverflow = 1U << 8U,           // counter overflow
};

[[nodiscard]] constexpr std::uint32_t to_mask(FaultCode code) noexcept {
  return static_cast<std::uint32_t>(code);
}

[[nodiscard]] constexpr bool has_fault(std::uint32_t faults, FaultCode code) noexcept {
  return (faults & to_mask(code)) != 0U;
}

[[nodiscard]] constexpr std::uint32_t operator|(FaultCode left, FaultCode right) noexcept {
  return to_mask(left) | to_mask(right);
}

}  // namespace pqfirmware

#endif  // PQFirmware_FAULT_HPP
