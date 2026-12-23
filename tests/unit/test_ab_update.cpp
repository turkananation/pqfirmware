// A/B update tests: slot policy, recovery fallback, anti-rollback floor and
// power-loss injection at every NVM mutation point.
//
// The NVM is the host simulation model (memory backed), and the OTP is the
// one-way simulation model. Power loss is modeled by refusing every mutating
// NVM operation after a fixed count, then rebooting a fresh manager over the
// same backing store - exactly the pattern used by the NVM journal tests.

#include <array>

#include "pqfw/boot/ab_update.hpp"
#include "pqfw/boot/anti_rollback.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "sim_host/sim_nvm.hpp"
#include "sim_host/sim_otp.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Error;
using pqfw::Result;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::boot::AbUpdateManager;
using pqfw::boot::AntiRollback;
using pqfw::boot::UpdateSlot;
using pqfw::boot::UpdateSlotState;

// NVM decorator that stops accepting mutations after a fixed number of
// operations: the power-loss injection point. Reads keep working.
class InjectableNvm final : public pqfw::hal::INvm {
 public:
  explicit InjectableNvm(pqfw::hal::INvm& inner) noexcept
      : inner_(inner), remaining_(0xFFFFFFFFU) {}

  void fail_after(u32 operations) noexcept { remaining_ = operations; }

  [[nodiscard]] Result<void> read(u32 offset, ByteSpan out) const noexcept override {
    return inner_.read(offset, out);
  }
  [[nodiscard]] Result<void> write(u32 offset, ConstByteSpan in) noexcept override {
    const Result<void> gate = consume();
    if (gate.is_err()) {
      return gate.error();
    }
    return inner_.write(offset, in);
  }
  [[nodiscard]] Result<void> erase(u32 offset, u32 length) noexcept override {
    const Result<void> gate = consume();
    if (gate.is_err()) {
      return gate.error();
    }
    return inner_.erase(offset, length);
  }
  [[nodiscard]] Result<void> sync() noexcept override {
    const Result<void> gate = consume();
    if (gate.is_err()) {
      return gate.error();
    }
    return inner_.sync();
  }
  [[nodiscard]] u32 capacity_bytes() const noexcept override {
    return inner_.capacity_bytes();
  }

 private:
  Result<void> consume() noexcept {
    if (remaining_ == 0U) {
      return Error::kBusy;
    }
    if (remaining_ != 0xFFFFFFFFU) {
      --remaining_;
    }
    return {};
  }

  pqfw::hal::INvm& inner_;
  u32 remaining_;
};

constexpr u32 kBase = 0x100U;

struct Fixture {
  pqfw::bsp::SimNvm nvm;
  pqfw::bsp::SimOtp otp;
  AntiRollback svn{otp, 0U};

  Fixture() {
    PQFW_CHECK(svn.initialize().is_ok());
  }

  AbUpdateManager manager() {
    return AbUpdateManager(nvm, svn, kBase);
  }
};

std::array<u8, pqfw::kHashBytes> digest_of(u8 seed) {
  std::array<u8, pqfw::kHashBytes> digest{};
  for (usize index = 0U; index < digest.size(); ++index) {
    digest[index] = static_cast<u8>((seed + index) & 0xFFU);
  }
  return digest;
}

Result<void> stage(AbUpdateManager& manager, UpdateSlot slot, u32 svn,
                   u8 seed) {
  const std::array<u8, pqfw::kHashBytes> digest = digest_of(seed);
  return manager.stage_update(
      slot, svn, ConstByteSpan(digest.data(), digest.size()));
}

// Leaves slot A Confirmed and the OTP floor at 1.
void confirmed_a(Fixture& fixture, AbUpdateManager& manager) {
  PQFW_CHECK(manager.initialize().is_ok());
  PQFW_CHECK(stage(manager, UpdateSlot::kA, 1U, 0x11U).is_ok());
  PQFW_CHECK(manager.activate_staged().is_ok());
  PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kA);
  PQFW_CHECK(manager.confirm_boot(UpdateSlot::kA).is_ok());
  PQFW_CHECK(fixture.svn.current().value() == 1U);
}

}  // namespace

void test_ab_update_basic() {
  Fixture fixture;
  {
    AbUpdateManager manager = fixture.manager();
    PQFW_CHECK(manager.select_boot_slot().error() == Error::kNotInitialized);
    PQFW_CHECK(manager.initialize().is_ok());
    // Blank store: nothing to boot yet.
    PQFW_CHECK(manager.select_boot_slot().error() == Error::kNotFound);
    PQFW_CHECK(manager.active_slot() == pqfw::boot::kNoUpdateSlot);

    // Stage A and run its trial.
    PQFW_CHECK(stage(manager, UpdateSlot::kA, 1U, 0x11U).is_ok());
    PQFW_CHECK(manager.record(UpdateSlot::kA).state == UpdateSlotState::kPending);
    PQFW_CHECK(manager.record(UpdateSlot::kA).trial_boots ==
               AbUpdateManager::kMaxTrialBoots);
    // The running slot is never staged over (none is running yet, then A).
    PQFW_CHECK(manager.activate_staged().is_ok());
    PQFW_CHECK(manager.active_slot() == UpdateSlot::kA);
    PQFW_CHECK(stage(manager, UpdateSlot::kA, 2U, 0x22U).error() ==
               Error::kInvalidState);
    PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kA);
    PQFW_CHECK(manager.record(UpdateSlot::kA).trial_boots ==
               AbUpdateManager::kMaxTrialBoots - 1U);
    PQFW_CHECK(manager.confirm_boot(UpdateSlot::kA).is_ok());
    PQFW_CHECK(manager.record(UpdateSlot::kA).state ==
               UpdateSlotState::kConfirmed);
    PQFW_CHECK(fixture.svn.current().value() == 1U);
    // Confirming a confirmed slot is a state error, not a silent repeat.
    PQFW_CHECK(manager.confirm_boot(UpdateSlot::kA).error() ==
               Error::kInvalidState);

    // Anti-rollback: an SVN below the OTP floor is refused at staging.
    PQFW_CHECK(stage(manager, UpdateSlot::kB, 0U, 0x33U).error() ==
               Error::kRollback);
    // Bad digest length.
    const std::array<u8, 4> short_digest{1U, 2U, 3U, 4U};
    PQFW_CHECK(manager
                   .stage_update(UpdateSlot::kB, 2U,
                                 ConstByteSpan(short_digest.data(),
                                               short_digest.size()))
                   .error() == Error::kInvalidLength);

    // Stage B (SVN 2), trial it, fail it: A remains the boot target.
    PQFW_CHECK(stage(manager, UpdateSlot::kB, 2U, 0x33U).is_ok());
    PQFW_CHECK(manager.activate_staged().is_ok());
    PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kB);
    const Result<UpdateSlot> fallback = manager.fail_boot(UpdateSlot::kB);
    PQFW_CHECK(fallback.is_ok());
    if (fallback.is_ok()) {
      PQFW_CHECK(fallback.value() == UpdateSlot::kA);
    }
    PQFW_CHECK(manager.record(UpdateSlot::kB).state == UpdateSlotState::kFailed);
    PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kA);

    // Invalidate the only good slot: nothing is bootable.
    PQFW_CHECK(manager.invalidate(UpdateSlot::kA).is_ok());
    PQFW_CHECK(manager.select_boot_slot().error() == Error::kNotFound);
  }

  // A reboot sees the same committed state.
  {
    AbUpdateManager rebooted = fixture.manager();
    PQFW_CHECK(rebooted.initialize().is_ok());
    PQFW_CHECK(rebooted.generation() >= 1U);
    PQFW_CHECK(rebooted.select_boot_slot().error() == Error::kNotFound);
  }
}

void test_ab_update_recovery_and_trials() {
  Fixture fixture;
  AbUpdateManager manager = fixture.manager();
  PQFW_CHECK(manager.initialize().is_ok());

  // Provision Recovery and A as confirmed images.
  PQFW_CHECK(stage(manager, UpdateSlot::kRecovery, 1U, 0x44U).is_ok());
  PQFW_CHECK(manager.activate_staged().is_ok());
  PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kRecovery);
  PQFW_CHECK(manager.confirm_boot(UpdateSlot::kRecovery).is_ok());
  PQFW_CHECK(stage(manager, UpdateSlot::kA, 1U, 0x11U).is_ok());
  PQFW_CHECK(manager.activate_staged().is_ok());
  PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kA);
  PQFW_CHECK(manager.confirm_boot(UpdateSlot::kA).is_ok());

  // Stage B and exhaust its trial boots: it is marked failed and A boots.
  PQFW_CHECK(stage(manager, UpdateSlot::kB, 2U, 0x55U).is_ok());
  PQFW_CHECK(manager.activate_staged().is_ok());
  for (u8 trial = 0U; trial < AbUpdateManager::kMaxTrialBoots; ++trial) {
    PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kB);
  }
  PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kA);
  PQFW_CHECK(manager.record(UpdateSlot::kB).state == UpdateSlotState::kFailed);

  // Explicit recovery rollback.
  PQFW_CHECK(manager.rollback_to_recovery().value() == UpdateSlot::kRecovery);
  PQFW_CHECK(manager.select_boot_slot().value() == UpdateSlot::kRecovery);

  // Recovery invalid: rollback fails closed.
  PQFW_CHECK(manager.invalidate(UpdateSlot::kRecovery).is_ok());
  PQFW_CHECK(manager.rollback_to_recovery().error() == Error::kNotFound);
}

void test_ab_update_power_loss_matrix() {
  // Injection points cover a full stage (write + sync), activate and confirm.
  for (u32 fail_after = 0U; fail_after < 8U; ++fail_after) {
    // Fresh store, then a confirmed A image.
    Fixture fixture;
    {
      AbUpdateManager manager = fixture.manager();
      confirmed_a(fixture, manager);
    }

    // Power loss during the update sequence.
    {
      InjectableNvm injectable(fixture.nvm);
      injectable.fail_after(fail_after);
      AbUpdateManager manager = AbUpdateManager(injectable, fixture.svn, kBase);
      PQFW_CHECK(manager.initialize().is_ok());
      (void)stage(manager, UpdateSlot::kB, 2U, 0x66U);
      (void)manager.activate_staged();
      (void)manager.select_boot_slot();
      (void)manager.confirm_boot(UpdateSlot::kB);
    }

    // Reboot on the same backing store: A is never lost, and B is either
    // absent or a fully committed record - never a torn one.
    AbUpdateManager rebooted = fixture.manager();
    PQFW_CHECK(rebooted.initialize().is_ok());
    const Result<UpdateSlot> selected = rebooted.select_boot_slot();
    PQFW_CHECK(selected.is_ok());
    if (selected.is_ok()) {
      PQFW_CHECK(selected.value() == UpdateSlot::kA ||
                 selected.value() == UpdateSlot::kB);
    }
    PQFW_CHECK(rebooted.record(UpdateSlot::kA).state ==
                   UpdateSlotState::kConfirmed ||
               rebooted.record(UpdateSlot::kA).state ==
                   UpdateSlotState::kPending);
    const UpdateSlotState b_state = rebooted.record(UpdateSlot::kB).state;
    PQFW_CHECK(b_state == UpdateSlotState::kEmpty ||
               b_state == UpdateSlotState::kPending ||
               b_state == UpdateSlotState::kConfirmed ||
               b_state == UpdateSlotState::kFailed);
    // A torn B record cannot carry a half-written digest: a Pending B has
    // the exact staged digest.
    if (b_state == UpdateSlotState::kPending) {
      const std::array<u8, pqfw::kHashBytes> expected = digest_of(0x66U);
      for (usize index = 0U; index < expected.size(); ++index) {
        PQFW_CHECK(rebooted.record(UpdateSlot::kB).digest[index] ==
                   expected[index]);
      }
    }
  }

  // A torn newest metadata copy rolls back to the previous committed state.
  Fixture fixture;
  {
    AbUpdateManager manager = fixture.manager();
    confirmed_a(fixture, manager);
    PQFW_CHECK(stage(manager, UpdateSlot::kB, 2U, 0x77U).is_ok());
  }
  // Corrupt the CRC of the second metadata copy (the one just written) and
  // reboot: the previous committed copy must win.
  fixture.nvm.inject_torn_write(
      kBase + static_cast<u32>(2U * AbUpdateManager::kRecordBytes - 1U), 0x00U);
  AbUpdateManager recovered = fixture.manager();
  PQFW_CHECK(recovered.initialize().is_ok());
  PQFW_CHECK(recovered.recoveries() >= 1U);
  PQFW_CHECK(recovered.record(UpdateSlot::kA).state ==
             UpdateSlotState::kConfirmed);
  PQFW_CHECK(recovered.select_boot_slot().value() == UpdateSlot::kA);
}

void test_ab_update_corrupt_store_fails_closed() {
  Fixture fixture;
  {
    AbUpdateManager manager = fixture.manager();
    PQFW_CHECK(manager.initialize().is_ok());
    PQFW_CHECK(stage(manager, UpdateSlot::kA, 1U, 0x22U).is_ok());
  }
  // Damage both metadata copies so neither CRC can verify and the store is
  // not blank: the manager must fail closed and stay unusable.
  // Byte 7 is the low byte of the big-endian version (currently 1); byte 4
  // would be the high byte, already zero, and would corrupt nothing.
  fixture.nvm.inject_torn_write(kBase + 7U, 0x00U);
  fixture.nvm.inject_torn_write(kBase + AbUpdateManager::kRecordBytes + 7U,
                               0x00U);
  AbUpdateManager corrupt = fixture.manager();
  PQFW_CHECK(corrupt.initialize().error() == Error::kIntegrityFailed);
  PQFW_CHECK(!corrupt.initialized());
  // Every operation refuses an uninitialized instance; a corrupt store is
  // never adopted as an empty one.
  PQFW_CHECK(corrupt.select_boot_slot().error() == Error::kNotInitialized);
  const std::array<u8, pqfw::kHashBytes> digest = digest_of(0x33U);
  PQFW_CHECK(corrupt
                 .stage_update(UpdateSlot::kA, 1U,
                               ConstByteSpan(digest.data(), digest.size()))
                 .error() == Error::kInvalidArgument);
}
