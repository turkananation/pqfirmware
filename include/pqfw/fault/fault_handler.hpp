#ifndef PQFW_FAULT_FAULT_HANDLER_HPP
#define PQFW_FAULT_FAULT_HANDLER_HPP

// Fail-closed fault dispatch with redundant latching and CFI token chaining.
//
// Every handled fault is validated against a monotonic CFI token sequence
// first. A token mismatch means the control flow was corrupted, so it is
// escalated to a CFI fault and the response is always zeroize-and-reset.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/fault/fi_guards.hpp"

namespace pqfw {
namespace fault {

enum class FaultCode : u32 {
  kNone = 0U,
  kIllegalInstruction = 1U << 0U,
  kLoadAccess = 1U << 1U,
  kStoreAccess = 1U << 2U,
  kStackOverflow = 1U << 3U,
  kCanary = 1U << 4U,
  kCfi = 1U << 5U,
  kMpu = 1U << 6U,
  kRedundancy = 1U << 7U,
  kWatchdog = 1U << 8U,
  kTamper = 1U << 9U,
  kSelfTest = 1U << 10U,
  kBootVerify = 1U << 11U,
  kZeroize = 1U << 12U,
  kUnknown = 1U << 31U,
};

constexpr u32 fault_mask(FaultCode code) noexcept {
  return static_cast<u32>(code);
}

enum class FaultAction : u8 {
  kHalt = 0,
  kReset = 1,
  kZeroizeAndReset = 2,
};

// The fault layer cannot call the FIPS zeroize controller directly (layer
// matrix: fault/ may include core/ and hal/ only), so the platform binds a
// responder at link time.
class IFaultResponder {
 public:
  IFaultResponder() = default;
  IFaultResponder(const IFaultResponder&) = delete;
  IFaultResponder& operator=(const IFaultResponder&) = delete;
  IFaultResponder(IFaultResponder&&) = delete;
  IFaultResponder& operator=(IFaultResponder&&) = delete;

  virtual void request_zeroize() noexcept = 0;
  virtual void request_reset() noexcept = 0;

 protected:
  ~IFaultResponder() = default;
};

// CFI token chain for the fault entry path lives in fi_guards.hpp
// (kFaultCfiInitial, kFaultCfiStepDispatch, kFaultCfiStepLatch, kFaultCfiFinal).

class FaultHandler {
 public:
  explicit FaultHandler(IFaultResponder& responder) noexcept;

  FaultHandler(const FaultHandler&) = delete;
  FaultHandler& operator=(const FaultHandler&) = delete;
  FaultHandler(FaultHandler&&) = delete;
  FaultHandler& operator=(FaultHandler&&) = delete;
  ~FaultHandler() = default;

  // `cfi_token` must equal kFaultCfiFinal; anything else is treated as a CFI
  // fault. The response is invoked before returning.
  [[nodiscard]] FaultAction handle(FaultCode code, u32 cfi_token) noexcept;

  [[nodiscard]] u32 latched() const noexcept { return latched_; }
  [[nodiscard]] bool is_latched() const noexcept { return latched_ != 0U; }
  [[nodiscard]] u32 fault_count() const noexcept { return fault_count_; }

  // Both the value and its complement must agree; a disagreement is itself a
  // fault that can never be cleared.
  [[nodiscard]] bool is_consistent() const noexcept {
    return latched_inverted_ == ~latched_;
  }

  [[nodiscard]] Result<void> clear(bool zeroize_completed) noexcept;

#if defined(PQFW_FAULT_INJECTION)
  // Test-only hook: corrupts the primary copy, leaving the shadow stale.
  void inject_latch_corruption_for_test(u32 value) noexcept { latched_ = value; }
#endif

 private:
  void latch(FaultCode code) noexcept;

  IFaultResponder& responder_;
  u32 latched_;
  u32 latched_inverted_;
  u32 fault_count_;
};

}  // namespace fault
}  // namespace pqfw

#endif  // PQFW_FAULT_FAULT_HANDLER_HPP
