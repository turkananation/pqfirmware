// Application entry for the freestanding host-sim firmware image.
//
// This is deliberately a small scaffold: it drives the FIPS lifecycle to the
// operational state, runs a bounded work loop, exercises a CFI-guarded fault
// path, and returns. It performs no cryptography and makes no claim. The
// image exists to prove the freestanding profile, the linker script, the
// no-heap trap, and the declared platform stack budget on a real ELF.

#include <array>

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/boot_chain.hpp"
#include "pqfw/boot/signed_image.hpp"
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
#include "pqfw/crypto/drbg_manager.hpp"
#include "pqfw/crypto/entropy_manager.hpp"
#include "pqfw/fault/trap_router.hpp"
#include "pqfw/hal/i_entropy.hpp"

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

// Secure-boot verification entry for the qemu RV32 BSP. The BSP owns the
// engine table (a partial table bound to the no_std PQCore shim, or an
// all-null table) and the embedded test image; this app-layer function owns
// the policy. Returns 0 only when the image hash and signature verify.
extern "C" int pqfw_app_verify_image(const pqfw::abi::PqcoreEngineApi* api,
                                    const pqfw::u8* image,
                                    pqfw::u32 image_len,
                                    const pqfw::u8* public_key,
                                    pqfw::u32 public_key_len,
                                    pqfw::u32 expected_sku_mask) {
  if (api == nullptr || image == nullptr || public_key == nullptr) {
    return static_cast<int>(pqfw::Error::kInvalidArgument);
  }
  const pqfw::Result<pqfw::boot::VerifiedImage> verified =
      pqfw::boot::verify_signed_image(
          *api, 0U, pqfw::ConstByteSpan(image, image_len),
          pqfw::ConstByteSpan(public_key, public_key_len), expected_sku_mask);
  if (verified.is_err()) {
    return static_cast<int>(verified.error());
  }
  return 0;
}

// Architecture trap policy entry for the qemu RV32 BSP. The BSP owns the trap
// vector, CSRs and timer; this classifies the cause and routes faults through
// the real FaultHandler. Returns 0 timer tick, 1 service call, 2 fault routed
// and recovered for bring-up, -1 otherwise.
extern "C" int pqfw_app_trap_dispatch(pqfw::u32 mcause) {
  const bool is_interrupt = (mcause & 0x80000000U) != 0U;
  const pqfw::u32 cause = mcause & 0x7FFFFFFFU;
  const pqfw::fault::TrapDecision decision =
      pqfw::fault::decide_trap(is_interrupt, cause);
  switch (decision.disposition) {
    case pqfw::fault::TrapDisposition::kTimerTick:
      return 0;
    case pqfw::fault::TrapDisposition::kServiceCall:
      return 1;
    case pqfw::fault::TrapDisposition::kFault:
      break;
    default:
      return -1;
  }

  class CountingResponder final : public pqfw::fault::IFaultResponder {
   public:
    void request_zeroize() noexcept override { ++zeroize_requests; }
    void request_reset() noexcept override { ++reset_requests; }
    pqfw::u32 zeroize_requests = 0U;
    pqfw::u32 reset_requests = 0U;
  };

  CountingResponder responder;
  pqfw::fault::FaultHandler handler(responder);
  pqfw::fault::CfiTokenGuard token(pqfw::fault::kFaultCfiInitial);
  token.step(pqfw::fault::kFaultCfiStepDispatch);
  token.step(pqfw::fault::kFaultCfiStepLatch);
  const pqfw::fault::FaultAction action =
      handler.handle(decision.code, token.token());
  if (action != pqfw::fault::FaultAction::kZeroizeAndReset) {
    return -1;
  }
  // Bring-up: the responder counts instead of resetting, so the latch is
  // cleared after the (simulated) zeroization to let the self-test continue.
  const pqfw::Result<void> cleared = handler.clear(true);
  return cleared.is_ok() ? 2 : -1;
}

// Entropy policy entry for the qemu RV32 BSP: the BSP supplies raw bytes, the
// firmware declares the source and drives the DRBG through the module.
extern "C" int pqfw_app_entropy_check(
    const pqfw::abi::PqcoreEngineApi* api, pqfw::hal::IEntropy* source) {
  if (api == nullptr || source == nullptr) {
    return static_cast<int>(pqfw::Error::kInvalidArgument);
  }
  pqfw::crypto::EntropyManager entropy(*source);
  std::array<pqfw::u8, 32U> raw{};
  if (entropy.fill(pqfw::ByteSpan(raw.data(), raw.size())).is_err()) {
    return static_cast<int>(pqfw::Error::kEntropyFailure);
  }
  const pqfw::crypto::EntropySourceDeclaration declaration{
      pqfw::abi::kPqcoreEntropyClassTestMock, 256U};
  pqfw::crypto::DrbgManager drbg(*source, *api, 0U, declaration);
  const pqfw::Result<void> initialized = drbg.initialize();
  if (api->module_instantiate_drbg == nullptr) {
    // No module boundary: the manager must latch instead of inventing
    // randomness.
    if (initialized.error() != pqfw::Error::kNotInitialized) {
      return static_cast<int>(pqfw::Error::kPolicyDenied);
    }
    if (!drbg.is_latched()) {
      return static_cast<int>(pqfw::Error::kFaultLatched);
    }
    return 0;
  }
  // A real DRBG boundary: initialization must succeed and two draws must
  // differ (the source is a deterministic test source on qemu, but the DRBG
  // output must still advance).
  if (initialized.is_err()) {
    return static_cast<int>(pqfw::Error::kEntropyFailure);
  }
  std::array<pqfw::u8, 32U> first{};
  std::array<pqfw::u8, 32U> second{};
  if (drbg.generate(pqfw::ByteSpan(first.data(), first.size())).is_err() ||
      drbg.generate(pqfw::ByteSpan(second.data(), second.size())).is_err()) {
    return static_cast<int>(pqfw::Error::kEntropyFailure);
  }
  bool differ = false;
  for (pqfw::usize index = 0U; index < first.size(); ++index) {
    differ = differ || (first[index] != second[index]);
  }
  return differ ? 0 : static_cast<int>(pqfw::Error::kPolicyDenied);
}
