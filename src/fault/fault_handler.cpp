#include "pqfw/fault/fault_handler.hpp"

namespace pqfw {
namespace fault {

FaultHandler::FaultHandler(IFaultResponder& responder) noexcept
    : responder_(responder), latched_(0U), latched_inverted_(0xFFFFFFFFU),
      fault_count_(0U) {}

void FaultHandler::latch(FaultCode code) noexcept {
  const u32 mask = fault_mask(code);
  if (!is_consistent()) {
    latched_ |= fault_mask(FaultCode::kRedundancy);
    latched_inverted_ = ~latched_;
  } else {
    latched_ |= mask;
    latched_inverted_ &= ~mask;
  }
  if (fault_count_ != 0xFFFFFFFFU) {
    ++fault_count_;
  }
}

FaultAction FaultHandler::handle(FaultCode code, u32 cfi_token) noexcept {
  FaultCode effective = code;
  if (cfi_token != kFaultCfiFinal) {
    effective = FaultCode::kCfi;
  }
  latch(effective);

  FaultAction action = FaultAction::kZeroizeAndReset;
  switch (effective) {
    case FaultCode::kNone:
      action = FaultAction::kHalt;
      break;
    case FaultCode::kWatchdog:
      action = FaultAction::kReset;
      break;
    case FaultCode::kIllegalInstruction:
    case FaultCode::kLoadAccess:
    case FaultCode::kStoreAccess:
    case FaultCode::kStackOverflow:
    case FaultCode::kCanary:
    case FaultCode::kCfi:
    case FaultCode::kMpu:
    case FaultCode::kRedundancy:
    case FaultCode::kTamper:
    case FaultCode::kSelfTest:
    case FaultCode::kBootVerify:
    case FaultCode::kZeroize:
    case FaultCode::kUnknown:
      action = FaultAction::kZeroizeAndReset;
      break;
  }

  if (action == FaultAction::kReset) {
    responder_.request_reset();
  } else if (action == FaultAction::kZeroizeAndReset) {
    responder_.request_zeroize();
    responder_.request_reset();
  }
  return action;
}

Result<void> FaultHandler::clear(bool zeroize_completed) noexcept {
  if (!zeroize_completed) {
    return Error::kInvalidState;
  }
  if (!is_consistent()) {
    return Error::kIntegrityFailed;
  }
  latched_ = 0U;
  latched_inverted_ = 0xFFFFFFFFU;
  return {};
}

}  // namespace fault
}  // namespace pqfw
