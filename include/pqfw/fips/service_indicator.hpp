#ifndef PQFW_FIPS_SERVICE_INDICATOR_HPP
#define PQFW_FIPS_SERVICE_INDICATOR_HPP

// 64-bit FIPS 140-3 service indicator returned with every command response.
//
// Layout (architecture specification 6.2):
//   bit 0      approved-mode status: 1 = approved algorithm, 0 = non-approved
//   bits 1-7   operation status
//   bits 8-15  active lifecycle state (ordinal, not the raw Hamming constant)
//   bits 16-63 reserved, zero
//
// The pqcore C ABI's `indicator` field uses the opposite polarity for its own
// one-byte field (0 = approved). from_pqcore_indicator() performs that
// conversion in exactly one place.

#include "pqfw/core/types.hpp"
#include "pqfw/fips/fsm.hpp"

namespace pqfw {
namespace fips {

enum class ServiceStatus : u8 {
  kSuccess = 0,
  kInvalidArgument = 1,
  kInvalidLength = 2,
  kOutOfRange = 3,
  kUnsupported = 4,
  kNotInitialized = 5,
  kInvalidState = 6,
  kFault = 7,
};

class ServiceIndicator {
 public:
  static constexpr u64 kApprovedMask = 0x1ULL;
  static constexpr u32 kStatusShift = 1U;
  static constexpr u64 kStatusMask = 0x7FULL;
  static constexpr u32 kStateShift = 8U;
  static constexpr u64 kStateMask = 0xFFULL;
  static constexpr u64 kReservedMask = ~((0x1ULL << 16U) - 1ULL);

  constexpr ServiceIndicator() noexcept : raw_(0U) {}
  constexpr explicit ServiceIndicator(u64 raw) noexcept : raw_(raw) {}

  [[nodiscard]] static constexpr u8 state_ordinal(FipsState state) noexcept {
    switch (state) {
      case FipsState::kPowerOn:
        return 0U;
      case FipsState::kEarlyHwInit:
        return 1U;
      case FipsState::kIntegrityCheck:
        return 2U;
      case FipsState::kPreOpSelfTests:
        return 3U;
      case FipsState::kOperational:
        return 4U;
      case FipsState::kZeroizing:
        return 5U;
      case FipsState::kErrorLatched:
        return 6U;
    }
    return 0xFFU;
  }

  [[nodiscard]] static constexpr ServiceIndicator make(bool approved,
                                                       ServiceStatus status,
                                                       FipsState state) noexcept {
    const u64 approved_field = approved ? kApprovedMask : 0U;
    const u64 status_field =
        (static_cast<u64>(status) & kStatusMask) << kStatusShift;
    const u64 state_field =
        (static_cast<u64>(state_ordinal(state)) & kStateMask) << kStateShift;
    return ServiceIndicator(approved_field | status_field | state_field);
  }

  // pqcore's one-byte indicator is 0 for approved, 1 for non-approved.
  [[nodiscard]] static constexpr ServiceIndicator from_pqcore_indicator(
      u8 pqcore_indicator, ServiceStatus status, FipsState state) noexcept {
    return make(pqcore_indicator == 0U, status, state);
  }

  [[nodiscard]] constexpr bool approved() const noexcept {
    return (raw_ & kApprovedMask) != 0U;
  }
  [[nodiscard]] constexpr ServiceStatus status() const noexcept {
    return static_cast<ServiceStatus>(
        static_cast<u8>((raw_ >> kStatusShift) & kStatusMask));
  }
  [[nodiscard]] constexpr u8 state_ordinal_value() const noexcept {
    return static_cast<u8>((raw_ >> kStateShift) & kStateMask);
  }
  [[nodiscard]] constexpr u64 raw() const noexcept { return raw_; }
  [[nodiscard]] constexpr bool reserved_clear() const noexcept {
    return (raw_ & kReservedMask) == 0U;
  }

 private:
  u64 raw_;
};

static_assert(sizeof(ServiceIndicator) == sizeof(u64),
              "service indicator must be one 64-bit word");

}  // namespace fips
}  // namespace pqfw

#endif  // PQFW_FIPS_SERVICE_INDICATOR_HPP
