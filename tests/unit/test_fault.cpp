#include <array>

#include "pqfw/fault/fault_handler.hpp"
#include "pqfw/fault/fi_guards.hpp"
#include "pqfw/fault/mpu_policy.hpp"
#include "pqfw/fault/redundancy.hpp"
#include "pqfw/fault/stack_canary.hpp"
#include "test_support.hpp"

namespace {

using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::fault::CfiScopeGuard;
using pqfw::fault::CfiTokenGuard;
using pqfw::fault::FaultAction;
using pqfw::fault::FaultCode;
using pqfw::fault::FaultHandler;
using pqfw::fault::IFaultResponder;
using pqfw::fault::MpuAccess;
using pqfw::fault::MpuPolicy;

class RecordingResponder final : public IFaultResponder {
 public:
  void request_zeroize() noexcept override { ++zeroize; }
  void request_reset() noexcept override { ++reset; }
  u32 zeroize = 0U;
  u32 reset = 0U;
};

void on_violation(void* context) noexcept {
  *static_cast<bool*>(context) = true;
}

}  // namespace

void test_fault_handler_latching() {
  RecordingResponder responder;
  FaultHandler handler(responder);
  PQFW_CHECK(!handler.is_latched());
  PQFW_CHECK(handler.is_consistent());

  PQFW_CHECK(handler.handle(FaultCode::kCanary, pqfw::fault::kFaultCfiFinal) ==
             FaultAction::kZeroizeAndReset);
  PQFW_CHECK(responder.zeroize == 1U);
  PQFW_CHECK(responder.reset == 1U);
  PQFW_CHECK(handler.is_latched());
  PQFW_CHECK(handler.is_consistent());
  PQFW_CHECK((handler.latched() & pqfw::fault::fault_mask(FaultCode::kCanary)) != 0U);
  PQFW_CHECK(handler.fault_count() == 1U);

  // Watchdog resets without zeroizing.
  PQFW_CHECK(handler.handle(FaultCode::kWatchdog, pqfw::fault::kFaultCfiFinal) ==
             FaultAction::kReset);
  PQFW_CHECK(responder.reset == 2U);
  PQFW_CHECK(responder.zeroize == 1U);

  // None halts.
  PQFW_CHECK(handler.handle(FaultCode::kNone, pqfw::fault::kFaultCfiFinal) ==
             FaultAction::kHalt);

  // A broken CFI chain is escalated to a CFI fault and zeroizes.
  PQFW_CHECK(handler.handle(FaultCode::kLoadAccess, 0x12345678U) ==
             FaultAction::kZeroizeAndReset);
  PQFW_CHECK((handler.latched() & pqfw::fault::fault_mask(FaultCode::kCfi)) != 0U);
  PQFW_CHECK(responder.zeroize == 2U);

  // Clearing requires completed zeroization.
  PQFW_CHECK(handler.clear(false).is_err());
  PQFW_CHECK(handler.clear(true).is_ok());
  PQFW_CHECK(!handler.is_latched());

#if defined(PQFW_FAULT_INJECTION)
  handler.inject_latch_corruption_for_test(0x1U);
  PQFW_CHECK(!handler.is_consistent());
  PQFW_CHECK(handler.clear(true).is_err());
  // Handling a fault repairs the pair and records the redundancy fault.
  PQFW_CHECK(handler.handle(FaultCode::kCanary, pqfw::fault::kFaultCfiFinal) ==
             FaultAction::kZeroizeAndReset);
  PQFW_CHECK(handler.is_consistent());
  PQFW_CHECK((handler.latched() & pqfw::fault::fault_mask(FaultCode::kRedundancy)) != 0U);
#endif
}

void test_cfi_token_chain() {
  CfiTokenGuard token(pqfw::fault::kFaultCfiInitial);
  PQFW_CHECK(token.steps() == 0U);
  token.step(pqfw::fault::kFaultCfiStepDispatch);
  PQFW_CHECK(token.steps() == 1U);
  PQFW_CHECK(!token.validate(pqfw::fault::kFaultCfiFinal));
  token.step(pqfw::fault::kFaultCfiStepLatch);
  PQFW_CHECK(token.validate(pqfw::fault::kFaultCfiFinal));

  // Reordering is detected (the mixer is not commutative).
  CfiTokenGuard reordered(pqfw::fault::kFaultCfiInitial);
  reordered.step(pqfw::fault::kFaultCfiStepLatch);
  reordered.step(pqfw::fault::kFaultCfiStepDispatch);
  PQFW_CHECK(!reordered.validate(pqfw::fault::kFaultCfiFinal));

  // Skipped step.
  CfiTokenGuard skipped(pqfw::fault::kFaultCfiInitial);
  skipped.step(pqfw::fault::kFaultCfiStepDispatch);
  PQFW_CHECK(!skipped.validate(pqfw::fault::kFaultCfiFinal));

  // Repeated step.
  CfiTokenGuard repeated(pqfw::fault::kFaultCfiInitial);
  repeated.step(pqfw::fault::kFaultCfiStepDispatch);
  repeated.step(pqfw::fault::kFaultCfiStepDispatch);
  repeated.step(pqfw::fault::kFaultCfiStepLatch);
  PQFW_CHECK(!repeated.validate(pqfw::fault::kFaultCfiFinal));

  // Scope guard invokes the violation handler unless disarmed.
  bool violated = false;
  {
    CfiScopeGuard guard(pqfw::fault::kFaultCfiInitial,
                        pqfw::fault::kFaultCfiFinal, on_violation, &violated);
    guard.step(pqfw::fault::kFaultCfiStepDispatch);
  }
  PQFW_CHECK(violated);

  violated = false;
  {
    CfiScopeGuard guard(pqfw::fault::kFaultCfiInitial,
                        pqfw::fault::kFaultCfiFinal, on_violation, &violated);
    guard.step(pqfw::fault::kFaultCfiStepDispatch);
    guard.step(pqfw::fault::kFaultCfiStepLatch);
    PQFW_CHECK(guard.valid());
  }
  PQFW_CHECK(!violated);

  violated = false;
  {
    CfiScopeGuard guard(pqfw::fault::kFaultCfiInitial,
                        pqfw::fault::kFaultCfiFinal, on_violation, &violated);
    guard.disarm();
  }
  PQFW_CHECK(!violated);
}

void test_redundant_comparison() {
  const std::array<u32, 4> left{1U, 2U, 3U, 4U};
  const std::array<u32, 4> same{1U, 2U, 3U, 4U};
  const std::array<u32, 4> different{1U, 2U, 3U, 5U};
  PQFW_CHECK(pqfw::fault::constant_time_redundant_equal(
      left.data(), same.data(), left.size()));
  PQFW_CHECK(!pqfw::fault::constant_time_redundant_equal(
      left.data(), different.data(), left.size()));

  pqfw::fault::Redundant<u32> redundant(0x1234U);
  PQFW_CHECK(redundant.is_consistent());
  PQFW_CHECK(redundant.value() == 0x1234U);
  PQFW_CHECK(redundant.set(0xABCDU));
  PQFW_CHECK(redundant.value() == 0xABCDU);
  PQFW_CHECK(redundant.is_consistent());

#if defined(PQFW_FAULT_INJECTION)
  redundant.inject_corruption_for_test(0U);
  PQFW_CHECK(!redundant.is_consistent());
  PQFW_CHECK(!redundant.set(1U));  // a corrupted pair is never laundered
  PQFW_CHECK(redundant.value() == 0xABCDU);
#endif
}

void test_stack_canary_and_watermark() {
  const u32 expected = pqfw::fault::canary_value(42U);
  PQFW_CHECK(pqfw::fault::canary_value(1U) != pqfw::fault::canary_value(2U));

  u32 guard = 0U;
  PQFW_CHECK(!pqfw::fault::check_canary(&guard, expected));
  guard = expected;
  PQFW_CHECK(pqfw::fault::check_canary(&guard, expected));
  guard ^= 1U;
  PQFW_CHECK(!pqfw::fault::check_canary(&guard, expected));

  {
    u32 storage = 0U;
    pqfw::fault::StackCanary canary(&storage, 7U);
    PQFW_CHECK(canary.intact());
    PQFW_CHECK(storage == pqfw::fault::canary_value(7U));
  }

  std::array<u8, 256> stack{};
  pqfw::fault::paint_stack(stack.data(), stack.size(), pqfw::kStackPaintByte);
  PQFW_CHECK(pqfw::fault::measure_stack_used(stack.data(), stack.size(),
                                             pqfw::kStackPaintByte) == 0U);
  // Simulate 64 bytes of use at the high end (the stack grows down).
  for (usize index = stack.size() - 64U; index < stack.size(); ++index) {
    stack[index] = 0U;
  }
  PQFW_CHECK(pqfw::fault::measure_stack_used(stack.data(), stack.size(),
                                             pqfw::kStackPaintByte) == 64U);
}

void test_mpu_policy_validation() {
  const MpuPolicy policy = pqfw::fault::make_default_policy();
  PQFW_CHECK(policy.count() == 5U);
  PQFW_CHECK(policy.validate().is_ok());
  PQFW_CHECK(policy.writable_executable_count() == 0U);
  PQFW_CHECK(policy.apply().error() == pqfw::Error::kUnsupported);

  MpuPolicy overlap;
  PQFW_CHECK(overlap.add_region(0x20000000U, 0x1000U, MpuAccess::kReadWrite, 1U).is_ok());
  PQFW_CHECK(overlap.add_region(0x20000800U, 0x1000U, MpuAccess::kReadWrite, 2U).is_ok());
  PQFW_CHECK(overlap.validate().error() == pqfw::Error::kPolicyDenied);

  MpuPolicy unaligned;
  PQFW_CHECK(unaligned.add_region(0x20000010U, 0x1000U, MpuAccess::kReadOnly, 1U).is_ok());
  PQFW_CHECK(unaligned.validate().error() == pqfw::Error::kInvalidArgument);

  MpuPolicy writable_executable;
  PQFW_CHECK(writable_executable
                 .add_region(0x30000000U, 0x1000U, MpuAccess::kReadWriteExecute, 1U)
                 .is_ok());
  PQFW_CHECK(writable_executable.validate().error() == pqfw::Error::kPolicyDenied);

  MpuPolicy bad_size;
  PQFW_CHECK(bad_size.add_region(0x30000000U, 0x1001U, MpuAccess::kReadOnly, 1U).error() ==
             pqfw::Error::kInvalidArgument);

  MpuPolicy full;
  for (u32 index = 0U; index < static_cast<u32>(MpuPolicy::kMaxRegions); ++index) {
    PQFW_CHECK(full
                   .add_region(0x40000000U + (index * 0x2000U), 0x2000U,
                               MpuAccess::kReadOnly, index)
                   .is_ok());
  }
  PQFW_CHECK(full.add_region(0x50000000U, 0x1000U, MpuAccess::kReadOnly, 99U).error() ==
             pqfw::Error::kOutOfRange);
}
