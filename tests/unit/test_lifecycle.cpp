// Device lifecycle, fuse model, debug lockdown and production lockout tests.
//
// The OTP is the host-simulation one-way fuse array; the MMIO production lock
// is the host-simulation register window. This is a functional model, not
// silicon fuse behaviour.

#include "pqfw/abi/pqforge_hal_regs.hpp"
#include "pqfw/boot/device_lifecycle.hpp"
#include "sim_host/sim_mmio.hpp"
#include "sim_host/sim_otp.hpp"
#include "test_support.hpp"

namespace {

using pqfw::boot::DeviceLifecycle;
using pqfw::boot::DeviceLifecycleState;

constexpr pqfw::u32 kBase = 16U;

}  // namespace

void test_lifecycle_forward_only() {
  pqfw::bsp::SimOtp otp;
  DeviceLifecycle lifecycle(otp, kBase);

  PQFW_CHECK(lifecycle.state().error() == pqfw::Error::kNotInitialized);
  PQFW_CHECK(lifecycle.initialize().is_ok());
  PQFW_CHECK(lifecycle.state().value() == DeviceLifecycleState::kManufacturing);
  PQFW_CHECK(lifecycle.debug_locked().value() == false);
  PQFW_CHECK(lifecycle.production().value() == false);
  PQFW_CHECK(lifecycle.fault_injection_allowed().value() == true);
  PQFW_CHECK(lifecycle.poisoned() == false);

  // No skipping and no regression.
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kOperational).error() ==
             pqfw::Error::kInvalidState);
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kManufacturing).error() ==
             pqfw::Error::kInvalidState);
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kProvisioned).is_ok());
  PQFW_CHECK(lifecycle.state().value() == DeviceLifecycleState::kProvisioned);
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kManufacturing).error() ==
             pqfw::Error::kInvalidState);
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kProvisioned).error() ==
             pqfw::Error::kInvalidState);

  // Operational requires debug lockdown first.
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kOperational).error() ==
             pqfw::Error::kPolicyDenied);
  PQFW_CHECK(lifecycle.lock_debug().is_ok());
  PQFW_CHECK(lifecycle.debug_locked().value() == true);
  // One-way: a second lockdown is refused, and nothing can clear it.
  PQFW_CHECK(lifecycle.lock_debug().error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kOperational).is_ok());
  PQFW_CHECK(lifecycle.state().value() == DeviceLifecycleState::kOperational);

  // Production is allowed once provisioned and debug-locked.
  PQFW_CHECK(lifecycle.enter_production().is_ok());
  PQFW_CHECK(lifecycle.production().value() == true);
  PQFW_CHECK(lifecycle.fault_injection_allowed().value() == false);
  PQFW_CHECK(lifecycle.enter_production().error() == pqfw::Error::kInvalidState);

  // RMA and end-of-life are forward-only, and RMA never returns to operation.
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kRma).is_ok());
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kOperational).error() ==
             pqfw::Error::kInvalidState);
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kEndOfLife).is_ok());
  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kRma).error() ==
             pqfw::Error::kInvalidState);
  PQFW_CHECK(lifecycle.fault_injection_allowed().value() == false);

  // The fuse words are thermometer-coded and one-way in the OTP model.
  PQFW_CHECK(otp.read_word(kBase).value() == 0x0FU);  // four bits, state 4
  PQFW_CHECK(otp.read_word(kBase + 1U).value() == 1U);
  PQFW_CHECK(otp.read_word(kBase + 2U).value() == 1U);

  // A reboot re-reads the same fuses.
  DeviceLifecycle rebooted(otp, kBase);
  PQFW_CHECK(rebooted.initialize().is_ok());
  PQFW_CHECK(rebooted.state().value() == DeviceLifecycleState::kEndOfLife);
}

void test_lifecycle_damaged_and_policy() {
  // A non-thermometer lifecycle word is damaged and poisons the instance.
  pqfw::bsp::SimOtp otp;
  otp.inject_torn_word(kBase, 0x05U);  // 0b101: not a thermometer code
  DeviceLifecycle damaged(otp, kBase);
  PQFW_CHECK(damaged.initialize().error() == pqfw::Error::kIntegrityFailed);
  PQFW_CHECK(damaged.poisoned());
  PQFW_CHECK(damaged.state().error() == pqfw::Error::kFaultLatched);
  PQFW_CHECK(damaged.lock_debug().error() == pqfw::Error::kFaultLatched);

  // Reserved bits in the debug/production words are also damage.
  pqfw::bsp::SimOtp stray;
  stray.inject_torn_word(kBase + 1U, 0x2U);
  DeviceLifecycle stray_bits(stray, kBase);
  PQFW_CHECK(stray_bits.initialize().error() == pqfw::Error::kIntegrityFailed);

  // Production cannot be entered in manufacturing or without debug lock.
  pqfw::bsp::SimOtp fresh;
  DeviceLifecycle locked_down(fresh, kBase);
  PQFW_CHECK(locked_down.initialize().is_ok());
  PQFW_CHECK(locked_down.enter_production().error() == pqfw::Error::kPolicyDenied);

  // Out-of-range state codes fail closed (five bits set is beyond end-of-life).
  pqfw::bsp::SimOtp over;
  over.inject_torn_word(kBase, 0x3FU);
  DeviceLifecycle overrun(over, kBase);
  PQFW_CHECK(overrun.initialize().error() == pqfw::Error::kIntegrityFailed);
}

void test_lifecycle_production_lock() {
  // The lifecycle verdict drives the MMIO production lock: while the platform
  // is in a development lifecycle, the fault-injection diagnostics are
  // writable; after the production fuse burns, every write is refused.
  namespace regs = pqfw::abi::hal_regs;
  const pqfw::u32 diag = pqfw::bsp::SimMmio::csr_absolute(regs::kFaultInjectDiag);

  pqfw::bsp::SimOtp otp;
  pqfw::bsp::SimMmio mmio;
  DeviceLifecycle lifecycle(otp, kBase);
  PQFW_CHECK(lifecycle.initialize().is_ok());

  const bool allowed = lifecycle.fault_injection_allowed().value();
  mmio.set_production_locked(!allowed);
  PQFW_CHECK(mmio.write32(diag, regs::kFaultInjectUnlockMagic).is_ok());
  PQFW_CHECK(mmio.fault_injection_armed());

  PQFW_CHECK(lifecycle.advance_to(DeviceLifecycleState::kProvisioned).is_ok());
  PQFW_CHECK(lifecycle.lock_debug().is_ok());
  PQFW_CHECK(lifecycle.enter_production().is_ok());
  const bool still_allowed = lifecycle.fault_injection_allowed().value();
  PQFW_CHECK(!still_allowed);
  mmio.set_production_locked(!still_allowed);
  PQFW_CHECK(mmio.write32(diag, regs::kFaultInjectState).error() ==
             pqfw::Error::kPolicyDenied);
  PQFW_CHECK(mmio.fault_injection_latch() == 0U);
}
