#include "pqfw/fault/trap_router.hpp"

namespace pqfw {
namespace fault {

namespace {

// RISC-V exception causes (privileged spec, volume II, table 3.2).
constexpr u32 kCauseInstructionMisaligned = 0U;
constexpr u32 kCauseInstructionAccess = 1U;
constexpr u32 kCauseIllegalInstruction = 2U;
constexpr u32 kCauseBreakpoint = 3U;
constexpr u32 kCauseLoadMisaligned = 4U;
constexpr u32 kCauseLoadAccess = 5U;
constexpr u32 kCauseStoreMisaligned = 6U;
constexpr u32 kCauseStoreAccess = 7U;
constexpr u32 kCauseEcallMachine = 11U;
constexpr u32 kCauseInstructionPage = 12U;
constexpr u32 kCauseLoadPage = 13U;
constexpr u32 kCauseStorePage = 15U;

// Interrupt causes.
constexpr u32 kCauseMachineSoftware = 3U;
constexpr u32 kCauseMachineTimer = 7U;

}  // namespace

FaultCode fault_code_for_exception(u32 cause) noexcept {
  switch (cause) {
    case kCauseInstructionMisaligned:
    case kCauseInstructionAccess:
    case kCauseIllegalInstruction:
    case kCauseInstructionPage:
      return FaultCode::kIllegalInstruction;
    case kCauseLoadMisaligned:
    case kCauseLoadAccess:
    case kCauseLoadPage:
      return FaultCode::kLoadAccess;
    case kCauseStoreMisaligned:
    case kCauseStoreAccess:
    case kCauseStorePage:
      return FaultCode::kStoreAccess;
    case kCauseEcallMachine:
      return FaultCode::kNone;
    case kCauseBreakpoint:
      return FaultCode::kCfi;
    default:
      return FaultCode::kUnknown;
  }
}

TrapDecision decide_trap(bool is_interrupt, u32 cause) noexcept {
  if (is_interrupt) {
    if (cause == kCauseMachineTimer) {
      return TrapDecision{TrapDisposition::kTimerTick, FaultCode::kNone};
    }
    // No other interrupt source is enabled in this image; receiving one means
    // the vector or the enable mask was corrupted.
    static_cast<void>(kCauseMachineSoftware);
    return TrapDecision{TrapDisposition::kFault, FaultCode::kUnknown};
  }
  const FaultCode code = fault_code_for_exception(cause);
  if (code == FaultCode::kNone) {
    return TrapDecision{TrapDisposition::kServiceCall, FaultCode::kNone};
  }
  return TrapDecision{TrapDisposition::kFault, code};
}

}  // namespace fault
}  // namespace pqfw
