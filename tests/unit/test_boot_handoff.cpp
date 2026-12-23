// Power-loss and fault injection for the signed-leaf handoff and the OTP
// floor. Every injected point is deterministic; after a reboot the journal
// must never reissue a leaf that may have been signed.

#include <array>

#include "pqfw/boot/journal_handoff.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/crypto/nvm_journal.hpp"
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
using pqfw::boot::HandoffCrashPoint;
using pqfw::boot::ILeafSigner;
using pqfw::boot::JournalHandoff;
using pqfw::crypto::IJournalMac;
using pqfw::crypto::KeySlotTable;
using pqfw::crypto::NvmJournal;

class TestMac final : public IJournalMac {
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
};

class RecordingSigner final : public ILeafSigner {
 public:
  [[nodiscard]] Result<void> sign_leaf(u32 leaf, ByteSpan auth_path,
                                      u32& auth_length) noexcept override {
    last_leaf = leaf;
    ++calls;
    const u32 length = auth_path.size() < 8U ? static_cast<u32>(auth_path.size()) : 8U;
    for (u32 index = 0U; index < length; ++index) {
      auth_path[index] = static_cast<u8>(leaf + index);
    }
    auth_length = length;
    return {};
  }

  u32 last_leaf = 0xFFFFFFFFU;
  u32 calls = 0U;
};

// OTP decorator that stops accepting burns after `remaining` operations: the
// power-loss point for the floor update. Reads keep working.
class InjectableOtp final : public pqfw::hal::IOtp {
 public:
  explicit InjectableOtp(pqfw::hal::IOtp& inner) noexcept
      : inner_(inner), remaining_(0xFFFFFFFFU), failed_(false) {}

  void fail_after(u32 burns) noexcept {
    remaining_ = burns;
    failed_ = false;
  }
  [[nodiscard]] bool failed() const noexcept { return failed_; }

  [[nodiscard]] Result<u32> read_word(u32 index) const noexcept override {
    return inner_.read_word(index);
  }
  [[nodiscard]] Result<void> burn_word(u32 index, u32 value) noexcept override {
    if (remaining_ == 0U) {
      failed_ = true;
      return Error::kTimeout;
    }
    --remaining_;
    return inner_.burn_word(index, value);
  }
  [[nodiscard]] u32 word_count() const noexcept override { return inner_.word_count(); }
  [[nodiscard]] bool is_locked() const noexcept override { return inner_.is_locked(); }

 private:
  pqfw::hal::IOtp& inner_;
  u32 remaining_;
  bool failed_;
};

struct Fixture {
  pqfw::bsp::SimNvm nvm;
  pqfw::bsp::SimOtp otp;
  KeySlotTable keys;
  TestMac mac;
  RecordingSigner signer;
  u32 key_handle;

  Fixture() : nvm(), otp(), keys(), mac(), signer(), key_handle(0U) {
    const Result<u32> handle = keys.allocate(7U);
    key_handle = handle.is_ok() ? handle.value() : 0U;
  }

  NvmJournal journal(pqfw::hal::INvm& store, pqfw::hal::IOtp& fuses,
                     u32 base = 0U) noexcept {
    return NvmJournal(store, fuses, keys, mac, base, key_handle, 0U);
  }
};

void test_handoff_crash_points() {
  // Crash at each step, reboot, and require the next signed leaf to be above
  // every leaf that was handed to the signer.
  const HandoffCrashPoint points[] = {HandoffCrashPoint::kAfterReserve,
                                      HandoffCrashPoint::kAfterCompare,
                                      HandoffCrashPoint::kAfterSign};
  for (const HandoffCrashPoint point : points) {
    Fixture fixture;
    u32 highest_signed = 0xFFFFFFFFU;
    u32 issued = 0xFFFFFFFFU;
    {
      NvmJournal journal = fixture.journal(fixture.nvm, fixture.otp);
      PQFW_CHECK(journal.provision(0U).is_ok());
      JournalHandoff handoff(journal, fixture.signer);
      const Result<u32> first = handoff.run_once();
      PQFW_CHECK(first.is_ok());
      if (first.is_ok()) {
        highest_signed = first.value();
      }
      handoff.set_crash_point(point);
      const Result<u32> crashed = handoff.run_once();
      PQFW_CHECK(crashed.error() == Error::kTimeout);
      if (fixture.signer.last_leaf != 0xFFFFFFFFU &&
          point == HandoffCrashPoint::kAfterSign) {
        issued = fixture.signer.last_leaf;
      }
      if (point == HandoffCrashPoint::kAfterReserve ||
          point == HandoffCrashPoint::kAfterCompare) {
        // Nothing was signed, but the durable reserve may exist.
        issued = journal.committed_index() - 1U;
      }
    }
    NvmJournal rebooted = fixture.journal(fixture.nvm, fixture.otp);
    PQFW_CHECK(rebooted.initialize().is_ok());
    JournalHandoff resumed(rebooted, fixture.signer);
    const Result<u32> next = resumed.run_once();
    PQFW_CHECK(next.is_ok());
    if (next.is_ok()) {
      // A possibly-signed leaf is never reissued after recovery.
      PQFW_CHECK(next.value() > highest_signed);
      if (issued != 0xFFFFFFFFU) {
        PQFW_CHECK(next.value() > issued);
      }
    }
  }
}

void test_handoff_index_fault_injection() {
  // Each injected fault is detected by the redundant copies or the CFI chain
  // and latches: the signer is never called and no token is handed out.
  enum class Injection { kIndexBit, kReservedBit, kComparison, kCfi };
  const Injection injections[] = {Injection::kIndexBit, Injection::kReservedBit,
                                  Injection::kComparison, Injection::kCfi};
  for (const Injection injection : injections) {
    Fixture fixture;
    NvmJournal journal = fixture.journal(fixture.nvm, fixture.otp);
    PQFW_CHECK(journal.provision(0U).is_ok());
    JournalHandoff handoff(journal, fixture.signer);
    switch (injection) {
      case Injection::kIndexBit:
        handoff.inject_index_bitflip(5U);
        break;
      case Injection::kReservedBit:
        handoff.inject_reserved_bitflip(11U);
        break;
      case Injection::kComparison:
        handoff.inject_comparison_result_flip();
        break;
      case Injection::kCfi:
        handoff.inject_cfi_step_corruption();
        break;
    }
    const Result<u32> run = handoff.run_once();
    PQFW_CHECK(run.error() == Error::kFaultLatched);
    PQFW_CHECK(handoff.fault_latched());
    PQFW_CHECK(fixture.signer.calls == 0U);
    // The latch is sticky: a second call refuses before touching the journal.
    const u32 signed_before = fixture.signer.calls;
    PQFW_CHECK(handoff.run_once().error() == Error::kFaultLatched);
    PQFW_CHECK(fixture.signer.calls == signed_before);
  }
}

void test_otp_floor_power_loss() {
  // A power loss during the OTP floor burn must leave a monotonic floor: the
  // rebooted journal is either rejected (below floor) or continues above the
  // highest issued leaf, never reuses a block that was already signed.
  for (u32 point = 0U; point < 3U; ++point) {
    Fixture fixture;
    InjectableOtp faulty(fixture.otp);
    faulty.fail_after(point);
    u32 floor_before = 0U;
    u32 index_before = 0U;
    {
      NvmJournal journal = fixture.journal(fixture.nvm, faulty);
      // Provisioning at 2048 burns blocks 0 and 1; the failure lands in the
      // middle of that sequence for some points.
      const Result<void> provisioned = journal.provision(2048U);
      if (provisioned.is_ok()) {
        floor_before = journal.floor();
        index_before = journal.committed_index();
      }
    }
    NvmJournal rebooted = fixture.journal(fixture.nvm, fixture.otp);
    const Result<void> opened = rebooted.initialize();
    if (opened.is_ok()) {
      PQFW_CHECK(rebooted.floor() >= floor_before);
      PQFW_CHECK(rebooted.committed_index() >= rebooted.floor() ||
                 rebooted.committed_index() == index_before);
      const Result<pqfw::crypto::ReservationToken> next = rebooted.reserve();
      if (next.is_ok()) {
        // The OTP floor is the lower bound; a reservation never drops below
        // it even when the burn was interrupted.
        PQFW_CHECK(next.value().index() >= rebooted.floor());
      }
    } else {
      // A store below the burned floor is rejected as a rollback, never used.
      PQFW_CHECK(opened.error() == Error::kRollback ||
                 opened.error() == Error::kNotInitialized);
    }
    if (!faulty.failed()) {
      break;
    }
  }
}

}  // namespace

void test_boot_handoff() {
  test_handoff_crash_points();
  test_handoff_index_fault_injection();
  test_otp_floor_power_loss();
}
