// Tamper and fault response wiring: the BSP tamper source is routed through
// the CFI-guarded FaultHandler to the zeroize controller and the key-slot
// table, and the result is a zeroize reset request.

#include <array>

#include "pqfw/app/security_monitor.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/crypto/nvm_journal.hpp"
#include "pqfw/fault/fault_handler.hpp"
#include "pqfw/fips/zeroize_controller.hpp"
#include "sim_host/sim_nvm.hpp"
#include "sim_host/sim_otp.hpp"
#include "sim_host/sim_reset.hpp"
#include "sim_host/sim_tamper.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Error;
using pqfw::Result;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::app::TamperMonitor;
using pqfw::app::ZeroizeFaultResponder;
using pqfw::crypto::KeySlotTable;
using pqfw::crypto::KeySlotState;
using pqfw::crypto::NvmJournal;
using pqfw::fault::FaultAction;
using pqfw::fault::FaultCode;
using pqfw::fault::FaultHandler;
using pqfw::fips::ZeroizeController;

struct Fixture {
  pqfw::bsp::SimTamper tamper;
  pqfw::bsp::SimReset reset;
  KeySlotTable keys;
  ZeroizeController zeroizer;
  std::array<u8, 32> mac_key;
  u32 handle;
  ZeroizeFaultResponder responder;
  FaultHandler faults;
  TamperMonitor monitor;

  Fixture()
      : tamper(), reset(), keys(), zeroizer(), mac_key{},
        handle(0U), responder(zeroizer, reset, keys), faults(responder),
        monitor(tamper, faults) {
    for (usize index = 0U; index < mac_key.size(); ++index) {
      mac_key[index] = static_cast<u8>(0xA0U + index);
    }
    const Result<u32> slot = keys.allocate(7U);
    handle = slot.is_ok() ? slot.value() : 0U;
  }

  void register_secrets() {
    PQFW_CHECK(zeroizer.add_region(mac_key.data(), mac_key.size(), 1U).is_ok());
    PQFW_CHECK(responder.add_key_slot(handle).is_ok());
  }
};

bool buffer_is_zero(const std::array<u8, 32>& buffer) {
  for (usize index = 0U; index < buffer.size(); ++index) {
    if (buffer[index] != 0U) {
      return false;
    }
  }
  return true;
}

void test_tamper_zeroizes_and_resets() {
  Fixture fixture;
  fixture.register_secrets();
  PQFW_CHECK(fixture.monitor.poll() == FaultAction::kHalt);
  PQFW_CHECK(fixture.monitor.events() == 0U);

  fixture.tamper.inject(pqfw::hal::TamperSource::kVoltage);
  const FaultAction action = fixture.monitor.poll();
  PQFW_CHECK(action == FaultAction::kZeroizeAndReset);
  PQFW_CHECK(fixture.monitor.events() == 1U);

  // The RAM secret is gone and the journal MAC key slot is retired: lookup
  // only resolves active slots, so the key is no longer usable.
  PQFW_CHECK(buffer_is_zero(fixture.mac_key));
  PQFW_CHECK(fixture.keys.lookup(fixture.handle).error() == Error::kInvalidState);
  PQFW_CHECK(fixture.keys.active_count() == 0U);
  PQFW_CHECK(fixture.responder.zeroize_completed());
  PQFW_CHECK(!fixture.responder.zeroize_failed());
  PQFW_CHECK(fixture.responder.retired_slots() == 1U);
  PQFW_CHECK(fixture.reset.zeroize_reset_requested());

  // The fault is latched and only clears after a completed zeroize.
  PQFW_CHECK(fixture.faults.is_latched());
  PQFW_CHECK(fixture.faults.is_consistent());
  PQFW_CHECK((fixture.faults.latched() & pqfw::fault::fault_mask(FaultCode::kTamper)) != 0U);
  PQFW_CHECK(fixture.faults.clear(false).error() == Error::kInvalidState);
  PQFW_CHECK(fixture.faults.clear(true).is_ok());

  // A tamper source cannot be cleared without zeroization.
  PQFW_CHECK(fixture.tamper
                 .clear(pqfw::hal::tamper_mask(pqfw::hal::TamperSource::kVoltage),
                        false)
                 .error() == Error::kInvalidState);
}

void test_mac_key_unrecoverable_after_reset() {
  // The journal binds its MAC key by handle. Once the tamper response retired
  // that slot, a rebooted journal on the same NVM store has no MAC key and
  // refuses to operate: the leaf state is not recoverable.
  Fixture fixture;
  fixture.register_secrets();
  pqfw::bsp::SimNvm nvm;
  pqfw::bsp::SimOtp otp;

  class TestMac final : public pqfw::crypto::IJournalMac {
   public:
    [[nodiscard]] Result<void> compute(u32 key_handle, ConstByteSpan data,
                                      ByteSpan out) noexcept override {
      if (out.size() != NvmJournal::kMacBytes) {
        return Error::kInvalidLength;
      }
      u32 state = 0x811C9DC5U ^ key_handle;
      for (usize index = 0U; index < data.size(); ++index) {
        state = (state ^ data[index]) * 16777619U;
      }
      for (usize index = 0U; index < out.size(); ++index) {
        state = state * 1664525U + 1013904223U;
        out[index] = static_cast<u8>(state >> 24U);
      }
      return {};
    }
  } mac;

  NvmJournal journal(nvm, otp, fixture.keys, mac, 0U, fixture.handle, 0U);
  PQFW_CHECK(journal.provision(0U).is_ok());
  PQFW_CHECK(journal.reserve().is_ok());

  fixture.tamper.inject(pqfw::hal::TamperSource::kDebugPort);
  PQFW_CHECK(fixture.monitor.poll() == FaultAction::kZeroizeAndReset);

  // Reboot with a fresh journal object over the same store.
  NvmJournal after_reset(nvm, otp, fixture.keys, mac, 0U, fixture.handle, 0U);
  PQFW_CHECK(after_reset.initialize().error() == Error::kInvalidState);
  PQFW_CHECK(after_reset.reserve().error() == Error::kInvalidState);
}

void test_fault_path_and_zeroize_failure() {
  // A non-tamper fault goes through the same responder.
  Fixture fixture;
  fixture.register_secrets();
  pqfw::fault::CfiTokenGuard token(pqfw::fault::kFaultCfiInitial);
  token.step(pqfw::fault::kFaultCfiStepDispatch);
  token.step(pqfw::fault::kFaultCfiStepLatch);
  PQFW_CHECK(fixture.faults.handle(FaultCode::kCanary, token.token()) ==
             FaultAction::kZeroizeAndReset);
  PQFW_CHECK(buffer_is_zero(fixture.mac_key));
  PQFW_CHECK(fixture.reset.zeroize_reset_requested());

  // A corrupted CFI chain is escalated to a CFI fault and still zeroizes.
  Fixture cfi;
  cfi.register_secrets();
  PQFW_CHECK(cfi.faults.handle(FaultCode::kCanary, 0xDEADBEEFU) ==
             FaultAction::kZeroizeAndReset);
  PQFW_CHECK((cfi.faults.latched() & pqfw::fault::fault_mask(FaultCode::kCfi)) != 0U);
  PQFW_CHECK(cfi.reset.zeroize_reset_requested());

  // A failed zeroize walk is never claimed as a completed zeroize: the key
  // slot stays active and only a plain system reset is requested.
  Fixture failing;
  failing.register_secrets();
  failing.zeroizer.inject_verification_failure(0U, 7U);
  PQFW_CHECK(failing.faults.handle(FaultCode::kCanary, pqfw::fault::kFaultCfiFinal) ==
             FaultAction::kZeroizeAndReset);
  PQFW_CHECK(failing.responder.zeroize_failed());
  PQFW_CHECK(!failing.responder.zeroize_completed());
  PQFW_CHECK(failing.responder.retired_slots() == 0U);
  const Result<const pqfw::crypto::KeySlot*> still_active =
      failing.keys.lookup(failing.handle);
  PQFW_CHECK(still_active.is_ok() &&
             still_active.value()->state == KeySlotState::kActive);
  PQFW_CHECK(!failing.reset.zeroize_reset_requested());
  PQFW_CHECK(failing.reset.system_reset_requested());
}

}  // namespace

void test_security_monitor() {
  test_tamper_zeroizes_and_resets();
  test_mac_key_unrecoverable_after_reset();
  test_fault_path_and_zeroize_failure();
}
