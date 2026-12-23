// Trap classification tests: the BSP trap vector maps architecture causes to
// timer ticks, service calls or FaultCodes; the response policy stays in
// FaultHandler.

#include "pqfw/fault/trap_router.hpp"
#include "test_support.hpp"

namespace {

using pqfw::fault::FaultCode;
using pqfw::fault::TrapDecision;
using pqfw::fault::TrapDisposition;
using pqfw::u32;

}  // namespace

void test_trap_router() {
  // Timer interrupt is a tick, not a fault.
  TrapDecision decision = pqfw::fault::decide_trap(true, 7U);
  PQFW_CHECK(decision.disposition == TrapDisposition::kTimerTick);
  PQFW_CHECK(decision.code == FaultCode::kNone);

  // Any other interrupt is unexpected and faults closed.
  decision = pqfw::fault::decide_trap(true, 3U);
  PQFW_CHECK(decision.disposition == TrapDisposition::kFault);
  PQFW_CHECK(decision.code == FaultCode::kUnknown);
  decision = pqfw::fault::decide_trap(true, 11U);
  PQFW_CHECK(decision.disposition == TrapDisposition::kFault);
  PQFW_CHECK(decision.code == FaultCode::kUnknown);

  // ecall from machine mode is a service call, not a fault.
  decision = pqfw::fault::decide_trap(false, 11U);
  PQFW_CHECK(decision.disposition == TrapDisposition::kServiceCall);
  PQFW_CHECK(decision.code == FaultCode::kNone);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(11U) == FaultCode::kNone);

  // Exception causes map to the documented fault classes.
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(0U) ==
             FaultCode::kIllegalInstruction);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(1U) ==
             FaultCode::kIllegalInstruction);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(2U) ==
             FaultCode::kIllegalInstruction);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(3U) == FaultCode::kCfi);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(4U) ==
             FaultCode::kLoadAccess);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(5U) ==
             FaultCode::kLoadAccess);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(6U) ==
             FaultCode::kStoreAccess);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(7U) ==
             FaultCode::kStoreAccess);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(12U) ==
             FaultCode::kIllegalInstruction);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(13U) ==
             FaultCode::kLoadAccess);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(15U) ==
             FaultCode::kStoreAccess);
  PQFW_CHECK(pqfw::fault::fault_code_for_exception(99U) == FaultCode::kUnknown);

  // Contract: the caller strips the interrupt bit; a raw mcause value is not
  // silently reinterpreted.
  decision = pqfw::fault::decide_trap(false, 0x80000007U);
  PQFW_CHECK(decision.disposition == TrapDisposition::kFault);
  PQFW_CHECK(decision.code == FaultCode::kUnknown);

  // Every fault decision carries a non-none code.
  for (u32 cause = 0U; cause < 32U; ++cause) {
    const TrapDecision interrupt = pqfw::fault::decide_trap(true, cause);
    PQFW_CHECK(interrupt.disposition != TrapDisposition::kFault ||
               interrupt.code != FaultCode::kNone);
    const TrapDecision exception = pqfw::fault::decide_trap(false, cause);
    PQFW_CHECK(exception.disposition != TrapDisposition::kFault ||
               exception.code != FaultCode::kNone);
  }
}
