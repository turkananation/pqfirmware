#ifndef PQFW_FIPS_ERROR_LATCH_HPP
#define PQFW_FIPS_ERROR_LATCH_HPP

// Sticky error latch with redundant inverted storage.
//
// A bit is latched in both copies: value |= bit and inverted &= ~bit. Any
// read that finds inverted != ~value reports corruption and can never be
// cleared. Clearing requires a completed zeroization.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fips {

enum class ErrorCode : u32 {
  kNone = 0U,
  kFsm = 1U << 0U,
  kIntegrity = 1U << 1U,
  kSelfTest = 1U << 2U,
  kEntropy = 1U << 3U,
  kCfi = 1U << 4U,
  kRedundancy = 1U << 5U,
  kCanary = 1U << 6U,
  kMpu = 1U << 7U,
  kBoot = 1U << 8U,
  kZeroize = 1U << 9U,
  kProtocol = 1U << 10U,
  kWatchdog = 1U << 11U,
  kTamper = 1U << 12U,
  kInternal = 1U << 13U,
  kCorruption = 1U << 31U,
};

constexpr u32 error_mask(ErrorCode code) noexcept {
  return static_cast<u32>(code);
}

class ErrorLatch {
 public:
  constexpr ErrorLatch() noexcept
      : value_(0U), inverted_(0xFFFFFFFFU), latched_(false) {}

  void latch(ErrorCode code) noexcept {
    const u32 mask = error_mask(code);
    if (!is_consistent()) {
      // The redundant copies already disagree: record corruption and
      // re-establish a consistent (but permanently dirty) pair.
      value_ |= error_mask(ErrorCode::kCorruption);
      inverted_ = ~value_;
      latched_ = true;
      return;
    }
    value_ |= mask;
    inverted_ &= ~mask;
    latched_ = true;
  }

  [[nodiscard]] bool is_latched() const noexcept { return latched_; }
  [[nodiscard]] u32 value() const noexcept { return value_; }

  // False means the redundant copies disagree: a fault occurred in the latch
  // itself and the only safe response is zeroize plus reset.
  [[nodiscard]] bool is_consistent() const noexcept {
    return inverted_ == ~value_;
  }

  [[nodiscard]] bool requires_zeroize() const noexcept {
    return (!is_consistent()) || (value_ != 0U);
  }

  // Clearing is refused until zeroization completed and both copies agree.
  [[nodiscard]] Result<void> clear(bool zeroize_completed) noexcept {
    if (!zeroize_completed) {
      return Error::kInvalidState;
    }
    if (!is_consistent()) {
      return Error::kIntegrityFailed;
    }
    if ((value_ & error_mask(ErrorCode::kCorruption)) != 0U) {
      // Corruption of the latch itself is permanent: it can be reported but
      // never cleared back to a clean state.
      return Error::kFaultLatched;
    }
    value_ = 0U;
    inverted_ = 0xFFFFFFFFU;
    latched_ = false;
    return {};
  }

#if defined(PQFW_FAULT_INJECTION)
  // Test-only hook: corrupts the primary copy, leaving the shadow stale.
  void inject_corruption_for_test(u32 value) noexcept { value_ = value; }
#endif

 private:
  u32 value_;
  u32 inverted_;
  bool latched_;
};

}  // namespace fips
}  // namespace pqfw

#endif  // PQFW_FIPS_ERROR_LATCH_HPP
