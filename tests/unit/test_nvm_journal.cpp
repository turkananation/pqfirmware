// NVM journal tests: reserve-before-sign, two-slot recovery, OTP floor,
// key-slot binding and power-loss injection at every NVM commit point.

#include <array>

#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/crypto/nvm_journal.hpp"
#include "pqfw/crypto/state_store_lms.hpp"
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
using pqfw::crypto::IJournalMac;
using pqfw::crypto::KeySlotTable;
using pqfw::crypto::NvmJournal;

// Deterministic keyed test MAC. NOT cryptographic and NOT a production
// binding: production binds PQCore HMAC-SHA-256 through this same interface.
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

// NVM decorator that stops accepting mutations after a fixed number of
// operations: the power-loss injection point. Reads keep working so the
// harness can inspect the damage; recovery uses a fresh journal on the same
// backing store, exactly like a reboot.
class InjectableNvm final : public pqfw::hal::INvm {
 public:
  explicit InjectableNvm(pqfw::hal::INvm& inner) noexcept
      : inner_(inner), remaining_(0xFFFFFFFFU), failed_(false) {}

  void fail_after(u32 operations) noexcept {
    remaining_ = operations;
    failed_ = false;
  }
  [[nodiscard]] bool failed() const noexcept { return failed_; }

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
      failed_ = true;
      return Error::kTimeout;
    }
    --remaining_;
    return {};
  }

  pqfw::hal::INvm& inner_;
  u32 remaining_;
  bool failed_;
};

struct Fixture {
  pqfw::bsp::SimNvm nvm;
  pqfw::bsp::SimOtp otp;
  KeySlotTable keys;
  TestMac mac;
  u32 key_handle;

  Fixture() : nvm(), otp(), keys(), mac(), key_handle(0U) {
    const Result<u32> handle = keys.allocate(7U);
    key_handle = handle.is_ok() ? handle.value() : 0U;
  }

  NvmJournal journal(u32 base = 0U) noexcept {
    return NvmJournal(nvm, otp, keys, mac, base, key_handle, 0U);
  }
  NvmJournal journal_over(pqfw::hal::INvm& nvm_view, u32 base = 0U) noexcept {
    return NvmJournal(nvm_view, otp, keys, mac, base, key_handle, 0U);
  }
};

}  // namespace

void test_nvm_journal_reserve_commit() {
  Fixture fixture;
  {
    NvmJournal journal = fixture.journal();
    PQFW_CHECK(journal.initialize().error() == Error::kNotInitialized);
    PQFW_CHECK(journal.provision(0U).is_ok());
    PQFW_CHECK(journal.committed_index() == 0U);
    PQFW_CHECK(journal.generation() == 1U);

    Result<pqfw::crypto::ReservationToken> token = journal.reserve();
    PQFW_CHECK(token.is_ok());
    PQFW_CHECK(token.value().index() == 0U);
    PQFW_CHECK(journal.committed_index() == 1U);
    PQFW_CHECK(journal.has_reservation());

    // A second reservation before commit is refused.
    PQFW_CHECK(journal.reserve().error() == Error::kInvalidState);

    const std::array<u8, 4U> auth{1U, 2U, 3U, 4U};
    PQFW_CHECK(journal.commit(std::move(token.value()),
                              ConstByteSpan(auth.data(), auth.size()))
                   .is_ok());
    PQFW_CHECK(!journal.has_reservation());
    PQFW_CHECK(journal.committed_index() == 1U);
    PQFW_CHECK(journal.auth_path()[0U] == 1U);
  }

  // A reboot reads the committed record back.
  NvmJournal reopened = fixture.journal();
  PQFW_CHECK(reopened.initialize().is_ok());
  PQFW_CHECK(reopened.committed_index() == 1U);
  PQFW_CHECK(reopened.generation() == 3U);
  PQFW_CHECK(reopened.recoveries() == 0U);
}

void test_nvm_journal_reservation_burn() {
  Fixture fixture;
  {
    NvmJournal journal = fixture.journal();
    PQFW_CHECK(journal.provision(10U).is_ok());
    PQFW_CHECK(journal.reserve().is_ok());
    // Power loss after the durable reserve, before signing/commit.
  }
  NvmJournal recovered = fixture.journal();
  PQFW_CHECK(recovered.initialize().is_ok());
  PQFW_CHECK(recovered.committed_index() == 11U);
  PQFW_CHECK(recovered.burned_reservations() == 1U);
  PQFW_CHECK(!recovered.has_reservation());

  // The next reservation is the burned leaf's successor, never the burned one.
  const Result<pqfw::crypto::ReservationToken> next = recovered.reserve();
  PQFW_CHECK(next.is_ok());
  PQFW_CHECK(next.value().index() == 11U);
}

void test_nvm_journal_torn_slot_recovery() {
  Fixture fixture;
  {
    NvmJournal journal = fixture.journal();
    PQFW_CHECK(journal.provision(100U).is_ok());
    Result<pqfw::crypto::ReservationToken> token = journal.reserve();
    PQFW_CHECK(token.is_ok());
    PQFW_CHECK(journal.commit(std::move(token.value()), ConstByteSpan()).is_ok());
    // Durable reserve of leaf 101 (index advances to 102), never committed:
    // a power loss here means the leaf may have been signed.
    PQFW_CHECK(journal.reserve().is_ok());
  }

  // Torn write: lose one MAC byte of the newest slot.
  std::array<u8, 2U * NvmJournal::kRecordBytes> slots{};
  PQFW_CHECK(fixture.nvm.read(0U, ByteSpan(slots.data(), slots.size())).is_ok());
  const u32 generation_a = pqfw::read_le32(slots.data() + 8U);
  const u32 generation_b =
      pqfw::read_le32(slots.data() + NvmJournal::kRecordBytes + 8U);
  const usize newest = generation_b > generation_a ? 1U : 0U;
  fixture.nvm.inject_torn_write(
      static_cast<u32>(newest * NvmJournal::kRecordBytes + 350U), 0x00U);

  NvmJournal recovered = fixture.journal();
  PQFW_CHECK(recovered.initialize().is_ok());
  // The possibly-signed leaf 101 is burned; the next index is 102.
  PQFW_CHECK(recovered.committed_index() == 102U);
  PQFW_CHECK(recovered.burned_reservations() == 1U);
  PQFW_CHECK(!recovered.has_reservation());
  const Result<pqfw::crypto::ReservationToken> next = recovered.reserve();
  PQFW_CHECK(next.is_ok());
  PQFW_CHECK(next.value().index() == 102U);

  // Both slots corrupt: no trusted state remains, fail closed.
  Fixture broken;
  {
    NvmJournal journal = broken.journal();
    PQFW_CHECK(journal.provision(0U).is_ok());
  }
  broken.nvm.inject_torn_write(8U, 0x00U);
  broken.nvm.inject_torn_write(NvmJournal::kRecordBytes + 8U, 0x00U);
  NvmJournal lost = broken.journal();
  PQFW_CHECK(lost.initialize().error() == Error::kNotInitialized);
}

void test_nvm_journal_power_loss_matrix() {
  // Inject a loss at every mutating NVM operation of (reserve, commit) and
  // require that recovery never reissues a leaf that a token handed out.
  for (u32 point = 0U; point < 12U; ++point) {
    Fixture fixture;
    {
      NvmJournal journal = fixture.journal();
      PQFW_CHECK(journal.provision(0U).is_ok());
    }
    u32 issued_leaf = 0xFFFFFFFFU;
    InjectableNvm faulty(fixture.nvm);
    faulty.fail_after(point);
    NvmJournal journal = fixture.journal_over(faulty);
    const Result<void> opened = journal.initialize();
    PQFW_CHECK(opened.is_ok());
    if (opened.is_err()) {
      continue;
    }
    Result<pqfw::crypto::ReservationToken> token = journal.reserve();
    if (token.is_ok()) {
      issued_leaf = token.value().index();
      pqfw::crypto::ReservationToken moved = std::move(token.value());
      (void)journal.commit(std::move(moved), ConstByteSpan());
    }
    // Reboot on the same backing store: never below the issued leaf + 1.
    NvmJournal recovered = fixture.journal();
    const Result<void> recovered_open = recovered.initialize();
    PQFW_CHECK(recovered_open.is_ok());
    if (recovered_open.is_err()) {
      continue;
    }
    if (issued_leaf != 0xFFFFFFFFU) {
      PQFW_CHECK(recovered.committed_index() >= issued_leaf + 1U);
      const Result<pqfw::crypto::ReservationToken> next = recovered.reserve();      PQFW_CHECK(next.is_ok());
      if (next.is_ok()) {
        PQFW_CHECK(next.value().index() >= issued_leaf + 1U);
      }
    }
    if (!faulty.failed()) {
      break;  // the operation completed: later points are the same
    }
  }
}

void test_nvm_journal_otp_floor() {
  Fixture fixture;
  NvmJournal journal = fixture.journal();
  PQFW_CHECK(journal.provision(5000U).is_ok());
  // Provisioning at 5000 burns blocks 0..3, so the floor is 4096.
  PQFW_CHECK(journal.floor() == 4096U);

  // Rollback within the unflushed window: still accepted by the floor.
  std::array<u8, 2U * NvmJournal::kRecordBytes> snapshot{};
  PQFW_CHECK(fixture.nvm.read(0U, ByteSpan(snapshot.data(), snapshot.size())).is_ok());
  PQFW_CHECK(journal.reserve().is_ok());
  PQFW_CHECK(fixture.nvm.write(0U, ConstByteSpan(snapshot.data(), snapshot.size())).is_ok());
  NvmJournal inside_window = fixture.journal();
  PQFW_CHECK(inside_window.initialize().is_ok());
  PQFW_CHECK(inside_window.committed_index() == 5000U);

  // Burn the floor past the snapshot: the replay is now rejected.
  PQFW_CHECK(fixture.otp.burn_word(0U, 1U << 4U).is_ok());  // block 4 -> floor 5120
  NvmJournal outside_window = fixture.journal();
  PQFW_CHECK(outside_window.initialize().error() == Error::kRollback);
}

void test_nvm_journal_key_slot_binding() {
  Fixture fixture;
  NvmJournal journal = fixture.journal();
  PQFW_CHECK(journal.provision(0U).is_ok());
  PQFW_CHECK(journal.reserve().is_ok());
  PQFW_CHECK(fixture.keys.retire(fixture.key_handle).is_ok());

  // The durable reservation is still recoverable, but no new MAC can be made
  // with a retired key: the journal refuses to operate.
  Fixture second;
  NvmJournal other = second.journal();
  PQFW_CHECK(other.provision(0U).is_ok());
  PQFW_CHECK(second.keys.retire(second.key_handle).is_ok());
  PQFW_CHECK(other.reserve().error() == Error::kInvalidState);

  // A handle that was never allocated is not a key.
  KeySlotTable empty_keys;
  NvmJournal unbound(second.nvm, second.otp, empty_keys, second.mac, 1000U,
                     8U, 0U);
  PQFW_CHECK(unbound.provision(0U).error() == Error::kInvalidState);
  NvmJournal zero_handle(second.nvm, second.otp, empty_keys, second.mac,
                         1000U, 0U, 0U);
  PQFW_CHECK(zero_handle.provision(0U).error() == Error::kInvalidArgument);
}

void test_nvm_journal_lms_store_coexistence() {
  // The journal and the existing LMS OTS record are separate NVM regions and
  // do not disturb each other.
  Fixture fixture;
  NvmJournal journal = fixture.journal(0U);
  PQFW_CHECK(journal.provision(0U).is_ok());
  PQFW_CHECK(journal.reserve().is_ok());

  constexpr u32 kLmsOffset = 4096U;
  pqfw::crypto::LmsStateStore lms(fixture.nvm, kLmsOffset);
  PQFW_CHECK(lms.initialize().is_ok());
  PQFW_CHECK(lms.reserve_next().is_ok());
  PQFW_CHECK(lms.burn().is_ok());
  PQFW_CHECK(lms.commit().is_ok());
  PQFW_CHECK(lms.committed_index() == 1U);

  NvmJournal reopened = fixture.journal(0U);
  PQFW_CHECK(reopened.initialize().is_ok());
  PQFW_CHECK(reopened.committed_index() == 1U);
  PQFW_CHECK(reopened.burned_reservations() == 1U);
}

void test_nvm_journal_record_layout() {
  // The record layout is a contract: flags is 16 bits at offset 6 and the
  // generation starts at offset 8, so no field overlaps another.
  Fixture fixture;
  NvmJournal journal = fixture.journal();
  PQFW_CHECK(journal.provision(5U).is_ok());

  std::array<u8, 2U * NvmJournal::kRecordBytes> raw{};
  PQFW_CHECK(fixture.nvm.read(0U, ByteSpan(raw.data(), raw.size())).is_ok());
  PQFW_CHECK(pqfw::read_le32(raw.data() + NvmJournal::kMagicOffset) ==
             NvmJournal::kMagic);
  PQFW_CHECK(pqfw::read_le16(raw.data() + NvmJournal::kVersionOffset) ==
             NvmJournal::kVersion);
  PQFW_CHECK(pqfw::read_le16(raw.data() + NvmJournal::kFlagsOffset) == 1U);
  PQFW_CHECK(pqfw::read_le32(raw.data() + NvmJournal::kGenerationOffset) == 1U);
  PQFW_CHECK(pqfw::read_le32(raw.data() + NvmJournal::kIndexOffset) == 5U);
  PQFW_CHECK(pqfw::read_le32(raw.data() + NvmJournal::kReservedOffset) ==
             NvmJournal::kNoReservation);
  PQFW_CHECK(NvmJournal::kFlagsOffset + sizeof(pqfw::u16) ==
             NvmJournal::kGenerationOffset);

  // A durable reservation is a separate slot: flags reserved, index one above
  // the reserved leaf, generation advanced.
  PQFW_CHECK(journal.reserve().is_ok());
  PQFW_CHECK(fixture.nvm.read(0U, ByteSpan(raw.data(), raw.size())).is_ok());
  const usize slot1 = NvmJournal::kRecordBytes;
  PQFW_CHECK(pqfw::read_le16(raw.data() + slot1 + NvmJournal::kFlagsOffset) == 2U);
  PQFW_CHECK(pqfw::read_le32(raw.data() + slot1 + NvmJournal::kGenerationOffset) == 2U);
  PQFW_CHECK(pqfw::read_le32(raw.data() + slot1 + NvmJournal::kIndexOffset) == 6U);
  PQFW_CHECK(pqfw::read_le32(raw.data() + slot1 + NvmJournal::kReservedOffset) == 5U);

  // Every header byte is authenticated. Flipping the high byte of the flags
  // field invalidates the slot, and recovery burns the possibly-signed leaf.
  fixture.nvm.inject_torn_write(
      static_cast<u32>(slot1 + NvmJournal::kFlagsOffset + 1U), 0xFFU);
  NvmJournal recovered = fixture.journal();
  PQFW_CHECK(recovered.initialize().is_ok());
  PQFW_CHECK(recovered.committed_index() == 6U);
  PQFW_CHECK(recovered.burned_reservations() == 1U);
  const Result<pqfw::crypto::ReservationToken> next = recovered.reserve();
  PQFW_CHECK(next.is_ok() && next.value().index() == 6U);
}
