#ifndef PQFW_CRYPTO_NVM_JOURNAL_HPP
#define PQFW_CRYPTO_NVM_JOURNAL_HPP

// Two-slot authenticated NVM journal with reserve-before-sign.
//
// Durability protocol for a stateful-signature index:
//   Idle -> Reserved -> Committed        (abort burns the reservation)
//
// - Two identical slots; a record is valid only when its CRC-32C and its MAC
//   both verify and its generation is the highest seen.
// - Reserve writes `index = i + 1, reserved = i` to the inactive slot and
//   syncs before the caller may sign leaf `i`. The caller gets a move-only
//   ReservationToken, never a bare index.
// - Commit rewrites the slot with the auth path, clears `reserved` and bumps
//   the generation.
// - Recovery never reuses a possibly-signed leaf: a torn slot, or a complete
//   reserve without a commit, burns the reservation and advances.
// - An OTP floor anchors the index outside the rewritable region. It is
//   updated in blocks (`kFloorBlockSize`), so a rollback can reuse at most the
//   unflushed window; that window is a documented security parameter, not a
//   default.
// - A MAC key is a typed KeySlotTable handle; the journal refuses to operate
//   without an active slot. The MAC itself is injected (production binds
//   PQCore HMAC-SHA-256; tests use a deterministic keyed test MAC).

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/hal/i_nvm.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace crypto {

// Production binding is PQCore's HMAC-SHA-256; the interface keeps the key in
// a key slot and never exposes key bytes to the journal.
class IJournalMac {
 public:
  IJournalMac() = default;
  IJournalMac(const IJournalMac&) = delete;
  IJournalMac& operator=(const IJournalMac&) = delete;
  IJournalMac(IJournalMac&&) = delete;
  IJournalMac& operator=(IJournalMac&&) = delete;

  // Writes exactly NvmJournal::kMacBytes to `out`.
  [[nodiscard]] virtual Result<void> compute(u32 key_handle,
                                            ConstByteSpan data,
                                            ByteSpan out) noexcept = 0;

 protected:
  ~IJournalMac() = default;
};

// Move-only proof that one leaf was durably reserved.
class ReservationToken {
 public:
  ReservationToken() noexcept : index_(0U), generation_(0U), valid_(false) {}
  ReservationToken(const ReservationToken&) = delete;
  ReservationToken& operator=(const ReservationToken&) = delete;
  ReservationToken(ReservationToken&& other) noexcept
      : index_(other.index_), generation_(other.generation_), valid_(other.valid_) {
    other.invalidate();
  }
  ReservationToken& operator=(ReservationToken&& other) noexcept {
    if (this != &other) {
      index_ = other.index_;
      generation_ = other.generation_;
      valid_ = other.valid_;
      other.invalidate();
    }
    return *this;
  }
  ~ReservationToken() = default;

  [[nodiscard]] u32 index() const noexcept { return index_; }
  [[nodiscard]] u32 generation() const noexcept { return generation_; }
  [[nodiscard]] bool is_valid() const noexcept { return valid_; }
  void invalidate() noexcept {
    index_ = 0U;
    generation_ = 0U;
    valid_ = false;
  }

 private:
  friend class NvmJournal;
  ReservationToken(u32 index, u32 generation) noexcept
      : index_(index), generation_(generation), valid_(true) {}

  u32 index_;
  u32 generation_;
  bool valid_;
};

class NvmJournal {
 public:
  static constexpr u32 kMagic = 0x4A524E4CU;  // "JRNL"
  static constexpr u16 kVersion = 1U;
  static constexpr usize kAuthPathBytes = 320U;  // h=10, n=32
  static constexpr usize kMacBytes = 32U;
  static constexpr usize kHeaderBytes = 24U;
  static constexpr usize kRecordBytes = 384U;
  static constexpr u32 kNoReservation = 0xFFFFFFFFU;
  // OTP block granularity: a rollback can reuse at most this many leaves.
  static constexpr u32 kFloorBlockSize = 1024U;

  // Record layout, version 1, little-endian fields. Flags is a 16-bit field;
  // the generation starts at the next word boundary, so no field overlaps.
  //   0    4  magic
  //   4    2  version
  //   6    2  flags (bit 0 committed, bit 1 reserved, exactly one set)
  //   8    4  generation
  //   12   4  index
  //   16   4  reserved (the leaf below index, or kNoReservation)
  //   20   4  auth path length
  //   24 320  auth path
  //   344 32  MAC
  //   376  4  CRC-32C over bytes [0, 376)
  //   380  4  reserved (zero)
  static constexpr usize kMagicOffset = 0U;
  static constexpr usize kVersionOffset = 4U;
  static constexpr usize kFlagsOffset = 6U;
  static constexpr usize kGenerationOffset = 8U;
  static constexpr usize kIndexOffset = 12U;
  static constexpr usize kReservedOffset = 16U;
  static constexpr usize kAuthLengthOffset = 20U;
  static constexpr usize kAuthOffset = 24U;
  static constexpr usize kMacOffset = kAuthOffset + kAuthPathBytes;
  static constexpr usize kCrcOffset = kMacOffset + kMacBytes;

  NvmJournal(hal::INvm& nvm, hal::IOtp& otp, KeySlotTable& keys,
             IJournalMac& mac, u32 base_offset, u32 mac_key_handle,
             u32 otp_word_base) noexcept;

  NvmJournal(const NvmJournal&) = delete;
  NvmJournal& operator=(const NvmJournal&) = delete;
  NvmJournal(NvmJournal&&) = delete;
  NvmJournal& operator=(NvmJournal&&) = delete;
  ~NvmJournal() = default;

  // Reads both slots, validates CRC/MAC/floor and recovers a torn or
  // uncommitted reservation. A blank journal needs provision().
  [[nodiscard]] Result<void> initialize() noexcept;

  // First-time initialization: both slots erased, OTP floor explicitly set.
  // Refused when any slot holds data.
  [[nodiscard]] Result<void> provision(u32 initial_index) noexcept;

  // Durably reserves committed_index() and returns its token.
  [[nodiscard]] Result<ReservationToken> reserve() noexcept;

  // Commits the reservation with an auth path (may be empty).
  [[nodiscard]] Result<void> commit(ReservationToken&& token,
                                   ConstByteSpan auth_path) noexcept;

  // Burns the reservation: the index stays advanced, the token is void.
  void abort(ReservationToken& token) noexcept;

  // OTP floor for the current index block, if it is not yet burned.
  [[nodiscard]] Result<void> advance_floor() noexcept;

  [[nodiscard]] u32 committed_index() const noexcept { return index_; }
  [[nodiscard]] u32 generation() const noexcept { return generation_; }
  [[nodiscard]] u32 floor() const noexcept { return floor_; }
  [[nodiscard]] bool has_reservation() const noexcept { return reserved_ != kNoReservation; }
  [[nodiscard]] u32 reserved_index() const noexcept { return reserved_; }
  [[nodiscard]] const std::array<u8, kAuthPathBytes>& auth_path() const noexcept {
    return auth_path_;
  }
  [[nodiscard]] u32 recoveries() const noexcept { return recoveries_; }
  [[nodiscard]] u32 burned_reservations() const noexcept { return burned_; }

 private:
  struct Record {
    u32 generation;
    u32 index;
    u32 reserved;
    u32 auth_length;
    std::array<u8, kAuthPathBytes> auth_path;
    bool valid;
    bool committed;
  };

  [[nodiscard]] Result<Record> read_slot(usize slot) const noexcept;
  [[nodiscard]] Result<void> write_slot(usize slot, bool committed, u32 index,
                                       u32 reserved, ConstByteSpan auth_path) noexcept;
  [[nodiscard]] Result<void> mac_slot(ByteSpan record) noexcept;
  [[nodiscard]] Result<u32> read_floor() const noexcept;
  [[nodiscard]] Result<void> burn_floor_block(u32 block) noexcept;

  hal::INvm& nvm_;
  hal::IOtp& otp_;
  KeySlotTable& keys_;
  IJournalMac& mac_;
  u32 base_offset_;
  u32 mac_key_handle_;
  u32 otp_word_base_;
  u32 index_;
  u32 generation_;
  u32 reserved_;
  u32 floor_;
  u32 active_slot_;
  u32 recoveries_;
  u32 burned_;
  std::array<u8, kAuthPathBytes> auth_path_;
  bool initialized_;
};

// The record layout is a contract, not a comment: every field is disjoint.
static_assert(NvmJournal::kFlagsOffset + sizeof(u16) <=
                  NvmJournal::kGenerationOffset,
              "16-bit flags must not overlap generation");
static_assert(NvmJournal::kGenerationOffset + sizeof(u32) <=
                  NvmJournal::kIndexOffset,
              "generation must not overlap index");
static_assert(NvmJournal::kIndexOffset + sizeof(u32) <=
                  NvmJournal::kReservedOffset,
              "index must not overlap reserved");
static_assert(NvmJournal::kReservedOffset + sizeof(u32) <=
                  NvmJournal::kAuthLengthOffset,
              "reserved must not overlap auth length");
static_assert(NvmJournal::kAuthOffset + NvmJournal::kAuthPathBytes <=
                  NvmJournal::kMacOffset,
              "auth path must not overlap MAC");
static_assert(NvmJournal::kMacOffset + NvmJournal::kMacBytes <=
                  NvmJournal::kCrcOffset,
              "MAC must not overlap CRC");
static_assert(NvmJournal::kCrcOffset + sizeof(u32) <=
                  NvmJournal::kRecordBytes,
              "CRC must fit the record");
static_assert(NvmJournal::kHeaderBytes == NvmJournal::kAuthOffset,
              "header ends at the auth path");

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_NVM_JOURNAL_HPP
