// Application entry for the freestanding host-sim firmware image.
//
// This is deliberately a small scaffold: it drives the FIPS lifecycle to the
// operational state, runs a bounded work loop, exercises a CFI-guarded fault
// path, and returns. It performs no cryptography and makes no claim. The
// image exists to prove the freestanding profile, the linker script, the
// no-heap trap, and the 64 KiB stack budget on a real ELF.

#include <array>

#include "pqfw/boot/boot_chain.hpp"
#include "pqfw/core/static_asserts.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/core/zeroize.hpp"
#include "pqfw/fault/fault_handler.hpp"
#include "pqfw/fault/fi_guards.hpp"
#include "pqfw/fault/stack_canary.hpp"
#include "pqfw/fips/error_latch.hpp"
#include "pqfw/fips/fsm.hpp"
#include "pqfw/fips/self_test_schedule.hpp"
#include "pqfw/fips/zeroize_controller.hpp"

namespace pqfw {
namespace app {

namespace {

class AppFaultResponder final : public fault::IFaultResponder {
 public:
  void request_zeroize() noexcept override {
    if (zeroize_requests_ != 0xFFFFFFFFU) {
      ++zeroize_requests_;
    }
  }
  void request_reset() noexcept override {
    if (reset_requests_ != 0xFFFFFFFFU) {
      ++reset_requests_;
    }
  }
  [[nodiscard]] u32 zeroize_requests() const noexcept { return zeroize_requests_; }
  [[nodiscard]] u32 reset_requests() const noexcept { return reset_requests_; }

 private:
  u32 zeroize_requests_ = 0U;
  u32 reset_requests_ = 0U;
};

// Drives the documented boot sequence: PowerOn -> EarlyHwInit ->
// IntegrityCheck -> PreOpSelfTests -> Operational, recording each boot-chain
// handoff as it completes. The Boot ROM ends after reset-vector and clock
// bring-up, stage 1 after the image integrity check, and stage 2 after the
// pre-operational self tests, leaving Application as the terminal stage.
Result<void> boot_to_operational(fips::FipsFsm& fsm) noexcept {
  boot::BootChain chain;

  Result<void> step = fsm.process(fips::FipsEvent::kResetVectorComplete);
  if (step.is_err()) {
    return step;
  }
  step = fsm.process(fips::FipsEvent::kClockStable);
  if (step.is_err()) {
    return step;
  }
  step = chain.advance(boot::BootStage::kBootStage1);
  if (step.is_err()) {
    return step;
  }

  step = fsm.process(fips::FipsEvent::kIntegrityPass);
  if (step.is_err()) {
    return step;
  }
  step = chain.advance(boot::BootStage::kBootStage2);
  if (step.is_err()) {
    return step;
  }

  step = fsm.process(fips::FipsEvent::kSelfTestsPass);
  if (step.is_err()) {
    return step;
  }
  step = chain.advance(boot::BootStage::kApplication);
  if (step.is_err()) {
    return step;
  }

  if (!chain.is_terminal()) {
    return Error::kInvalidState;
  }
  return {};
}

// Bounded work loop: at most `max_cycles` iterations, each guarded by a CFI
// token chain. Returns the number of completed cycles.
u32 run_cycles(u32 max_cycles, const fips::FipsFsm& fsm) noexcept {
  u32 cycles = 0U;
  for (u32 iteration = 0U; iteration < max_cycles; ++iteration) {
    if (!fsm.service_executable(true, true, false)) {
      break;
    }
    fault::CfiTokenGuard token(fault::kFaultCfiInitial);
    token.step(fault::kFaultCfiStepDispatch);
    token.step(fault::kFaultCfiStepLatch);
    if (!token.validate(fault::kFaultCfiFinal)) {
      break;
    }
    ++cycles;
  }
  return cycles;
}

}  // namespace

// Runs one bounded application session. No infinite loop: the startup code
// halts after it returns.
Result<u32> run_session() noexcept {
  fips::FipsFsm fsm;
  fips::ErrorLatch errors;
  fips::SelfTestSchedule schedule;

  const Result<void> booted = boot_to_operational(fsm);
  if (booted.is_err()) {
    errors.latch(fips::ErrorCode::kFsm);
    return booted.error();
  }

  for (usize index = 0U; index < fips::SelfTestSchedule::kCount; ++index) {
    const fips::SelfTestEntry& test = schedule.entry(index);
    if (test.required_at_boot) {
      const Result<void> marked = schedule.mark_run(test.id, 0U, true);
      if (marked.is_err()) {
        errors.latch(fips::ErrorCode::kSelfTest);
        return marked.error();
      }
    }
  }
  if (!schedule.all_boot_tests_passed()) {
    errors.latch(fips::ErrorCode::kSelfTest);
    return Error::kSelfTestFailed;
  }

  const u32 cycles = run_cycles(8U, fsm);

  // Exercise guaranteed zeroization on a local secret buffer.
  std::array<u8, 128> secret{};
  for (usize index = 0U; index < secret.size(); ++index) {
    secret[index] = static_cast<u8>((index ^ 0x5AU) & 0xFFU);
  }
  fips::ZeroizeController zeroizer;
  const Result<void> registered =
      zeroizer.add_region(secret.data(), secret.size(), 1U);
  if (registered.is_err()) {
    errors.latch(fips::ErrorCode::kZeroize);
    return registered.error();
  }
  const Result<void> zeroized = zeroizer.zeroize_all();
  if (zeroized.is_err() || !zeroizer.is_zeroized()) {
    errors.latch(fips::ErrorCode::kZeroize);
    return Error::kZeroizeFailed;
  }

  // Exercise the CFI-guarded fault path: a valid token chain must produce a
  // zeroize-and-reset response, and the latch must only clear after zeroize.
  AppFaultResponder responder;
  fault::FaultHandler faults(responder);
  fault::CfiTokenGuard token(fault::kFaultCfiInitial);
  token.step(fault::kFaultCfiStepDispatch);
  token.step(fault::kFaultCfiStepLatch);
  const fault::FaultAction action =
      faults.handle(fault::FaultCode::kCanary, token.token());
  if (action != fault::FaultAction::kZeroizeAndReset) {
    return Error::kFaultLatched;
  }
  const Result<void> cleared = faults.clear(true);
  if (cleared.is_err()) {
    return cleared.error();
  }

  // Zeroizing -> ErrorLatched completes the documented lifecycle.
  const Result<void> zeroize_event = fsm.process(fips::FipsEvent::kZeroizeCommand);
  if (zeroize_event.is_err()) {
    return zeroize_event.error();
  }
  const Result<void> latched = fsm.process(fips::FipsEvent::kZeroizeComplete);
  if (latched.is_err()) {
    return latched.error();
  }
  return cycles;
}

}  // namespace app
}  // namespace pqfw

// C entry point called by _start in bsp/sim_host/startup.cpp and the
// qemu BSP startups. The return value is the pass code: 0 on success,
// otherwise the pqfw Error value that ended the session. The host-sim
// startup exits with it; the RISC-V startups map it onto the SiFive test
// finisher and the Cortex-M startup onto the semihosting stop reason.
extern "C" int pqfw_app_main() {
  const pqfw::Result<pqfw::u32> session = pqfw::app::run_session();
  if (session.is_err()) {
    return static_cast<int>(session.error());
  }
  return 0;
}
