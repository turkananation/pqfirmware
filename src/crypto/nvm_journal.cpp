#include "pqfw/crypto/nvm_journal.hpp"

#include "pqfw/core/crc32c.hpp"
#include "pqfw/core/ct.hpp"

namespace pqfw {
namespace crypto {

namespace {

constexpr u32 kFlagCommitted = 1U << 0U;
constexpr u32 kFlagReserved = 1U << 1U;

constexpr u16 read_le16_field(const u8* data) noexcept {
  return static_cast<u16>(static_cast<u32>(data[0]) |
                          (static_cast<u32>(data[1]) << 8U));
}

void write_le16_field(u8* data, u16 value) noexcept {
  data[0] = static_cast<u8>(value & 0xFFU);
  data[1] = static_cast<u8>((value >> 8U) & 0xFFU);
}

bool all_erased(const u8* data, usize length) noexcept {
  for (usize index = 0U; index < length; ++index) {
    if (data[index] != 0xFFU) {
      return false;
    }
  }
  return true;
}

}  // namespace

NvmJournal::NvmJournal(hal::INvm& nvm, hal::IOtp& otp, KeySlotTable& keys,
                       IJournalMac& mac, u32 base_offset,
                       u32 mac_key_handle, u32 otp_word_base) noexcept
    : nvm_(nvm), otp_(otp), keys_(keys), mac_(mac), base_offset_(base_offset),
      mac_key_handle_(mac_key_handle), otp_word_base_(otp_word_base), index_(0U),
      generation_(0U), reserved_(kNoReservation), floor_(0U), active_slot_(0U),
      recoveries_(0U), burned_(0U), auth_path_{}, initialized_(false) {}

Result<void> NvmJournal::mac_slot(ByteSpan record) noexcept {
  const Result<const KeySlot*> slot = keys_.lookup(mac_key_handle_);
  if (slot.is_err()) {
    return slot.error();
  }
  if (slot.value()->state != KeySlotState::kActive) {
    return Error::kInvalidState;
  }
  std::array<u8, kMacBytes> mac{};
  const Result<void> computed = mac_.compute(
      mac_key_handle_, ConstByteSpan(record.data(), NvmJournal::kMacOffset),
      ByteSpan(mac.data(), mac.size()));
  if (computed.is_err()) {
    return computed.error();
  }
  for (usize index = 0U; index < mac.size(); ++index) {
    record[NvmJournal::kMacOffset + index] = mac[index];
  }
  return {};
}

Result<NvmJournal::Record> NvmJournal::read_slot(usize slot) const noexcept {
  std::array<u8, kRecordBytes> raw{};
  const Result<void> read = nvm_.read(
      base_offset_ + static_cast<u32>(slot) * static_cast<u32>(kRecordBytes),
      ByteSpan(raw.data(), raw.size()));
  if (read.is_err()) {
    return read.error();
  }
  Record record{};
  record.valid = false;
  record.committed = false;
  if (all_erased(raw.data(), raw.size())) {
    return record;
  }
  if (read_le32(raw.data() + NvmJournal::kMagicOffset) != kMagic ||
      read_le16_field(raw.data() + NvmJournal::kVersionOffset) != kVersion) {
    return record;  // torn or foreign: invalid, not fatal
  }
  const u32 stored_crc = read_le32(raw.data() + NvmJournal::kCrcOffset);
  const u32 computed_crc =
      crc32c(ConstByteSpan(raw.data(), NvmJournal::kCrcOffset));
  if (stored_crc != computed_crc) {
    return record;
  }
  // Recompute the MAC over the header and auth path and compare in constant
  // time against the stored value.
  const Result<const KeySlot*> key = keys_.lookup(mac_key_handle_);
  if (key.is_err()) {
    return key.error();
  }
  if (key.value()->state != KeySlotState::kActive) {
    return Error::kInvalidState;
  }
  std::array<u8, kMacBytes> mac{};
  const Result<void> computed = mac_.compute(
      mac_key_handle_, ConstByteSpan(raw.data(), NvmJournal::kMacOffset),
      ByteSpan(mac.data(), mac.size()));
  if (computed.is_err()) {
    return computed.error();
  }
  if (!ct_equal_bytes(mac.data(), raw.data() + NvmJournal::kMacOffset, mac.size())) {
    return record;
  }
  const u32 flags = read_le16_field(raw.data() + NvmJournal::kFlagsOffset);
  const u32 auth_length = read_le32(raw.data() + NvmJournal::kAuthLengthOffset);
  if (auth_length > kAuthPathBytes) {
    return record;
  }
  record.generation = read_le32(raw.data() + NvmJournal::kGenerationOffset);
  record.index = read_le32(raw.data() + NvmJournal::kIndexOffset);
  record.reserved = read_le32(raw.data() + NvmJournal::kReservedOffset);
  record.auth_length = auth_length;
  for (usize index = 0U; index < auth_length; ++index) {
    record.auth_path[index] = raw[NvmJournal::kAuthOffset + index];
  }
  const bool committed = (flags & kFlagCommitted) != 0U;
  const bool reserved = (flags & kFlagReserved) != 0U;
  if (committed == reserved) {
    return record;  // exactly one state flag
  }
  if (record.reserved != kNoReservation &&
      record.reserved + 1U != record.index) {
    return record;  // reservation must point at the leaf below the index
  }
  if (record.generation == 0U) {
    return record;
  }
  record.valid = true;
  record.committed = committed;
  return record;
}

Result<void> NvmJournal::write_slot(usize slot, bool committed, u32 index,
                                    u32 reserved,
                                    ConstByteSpan auth_path) noexcept {
  if (auth_path.size() > kAuthPathBytes) {
    return Error::kInvalidLength;
  }
  std::array<u8, kRecordBytes> raw{};
  for (usize pos = 0U; pos < raw.size(); ++pos) {
    raw[pos] = 0U;
  }
  write_le32(raw.data() + NvmJournal::kMagicOffset, kMagic);
  write_le16_field(raw.data() + NvmJournal::kVersionOffset, kVersion);
  write_le16_field(raw.data() + NvmJournal::kFlagsOffset,
                   committed ? static_cast<u16>(kFlagCommitted)
                             : static_cast<u16>(kFlagReserved));
  write_le32(raw.data() + NvmJournal::kGenerationOffset, generation_ + 1U);
  write_le32(raw.data() + NvmJournal::kIndexOffset, index);
  write_le32(raw.data() + NvmJournal::kReservedOffset, reserved);
  write_le32(raw.data() + NvmJournal::kAuthLengthOffset, static_cast<u32>(auth_path.size()));
  for (usize pos = 0U; pos < auth_path.size(); ++pos) {
    raw[NvmJournal::kAuthOffset + pos] = auth_path[pos];
  }
  const Result<void> mac_done =
      mac_slot(ByteSpan(raw.data(), raw.size()));
  if (mac_done.is_err()) {
    return mac_done.error();
  }
  write_le32(raw.data() + NvmJournal::kCrcOffset,
             crc32c(ConstByteSpan(raw.data(), NvmJournal::kCrcOffset)));

  const u32 offset =
      base_offset_ + static_cast<u32>(slot) * static_cast<u32>(kRecordBytes);
  const Result<void> written =
      nvm_.write(offset, ConstByteSpan(raw.data(), raw.size()));
  if (written.is_err()) {
    return written.error();
  }
  const Result<void> synced = nvm_.sync();
  if (synced.is_err()) {
    return synced.error();
  }
  const Result<Record> readback = read_slot(slot);
  if (readback.is_err()) {
    return readback.error();
  }
  if (!readback.value().valid || readback.value().index != index ||
      readback.value().committed != committed ||
      readback.value().generation != generation_ + 1U ||
      readback.value().reserved != reserved) {
    return Error::kIntegrityFailed;
  }
  return {};
}

Result<u32> NvmJournal::read_floor() const noexcept {
  u32 highest = 0U;
  bool any = false;
  // 32 OTP words cover 1024 blocks (1 MiB of leaves) at 1024 leaves/block.
  for (u32 word_index = 0U; word_index < 32U; ++word_index) {
    const Result<u32> word = otp_.read_word(otp_word_base_ + word_index);
    if (word.is_err()) {
      return word.error();
    }
    for (u32 bit = 0U; bit < 32U; ++bit) {
      if ((word.value() & (1U << bit)) != 0U) {
        const u32 block = word_index * 32U + bit;
        if (!any || block > highest) {
          highest = block;
          any = true;
        }
      }
    }
  }
  return any ? (highest + 1U) * kFloorBlockSize : 0U;
}

Result<void> NvmJournal::burn_floor_block(u32 block) noexcept {
  const u32 word_index = block / 32U;
  const u32 bit = block % 32U;
  const Result<u32> word = otp_.read_word(otp_word_base_ + word_index);
  if (word.is_err()) {
    return word.error();
  }
  if ((word.value() & (1U << bit)) != 0U) {
    return {};  // already burned
  }
  return otp_.burn_word(otp_word_base_ + word_index, 1U << bit);
}

Result<void> NvmJournal::advance_floor() noexcept {
  const u32 target_block = index_ / kFloorBlockSize;
  u32 burned_block = floor_ / kFloorBlockSize;
  while (burned_block < target_block) {
    const Result<void> burned = burn_floor_block(burned_block);
    if (burned.is_err()) {
      return burned.error();
    }
    ++burned_block;
  }
  const Result<u32> floor = read_floor();
  if (floor.is_err()) {
    return floor.error();
  }
  floor_ = floor.value();
  if (index_ < floor_) {
    return Error::kRollback;
  }
  return {};
}

Result<void> NvmJournal::initialize() noexcept {
  if (initialized_) {
    return Error::kInvalidState;
  }
  const Result<u32> floor = read_floor();
  if (floor.is_err()) {
    return floor.error();
  }
  floor_ = floor.value();

  const Result<Record> slot_a = read_slot(0U);
  if (slot_a.is_err()) {
    return slot_a.error();
  }
  const Result<Record> slot_b = read_slot(1U);
  if (slot_b.is_err()) {
    return slot_b.error();
  }
  const Record records[2] = {slot_a.value(), slot_b.value()};
  const bool valid_a = records[0].valid;
  const bool valid_b = records[1].valid;
  if (!valid_a && !valid_b) {
    return Error::kNotInitialized;
  }
  usize chosen = 0U;
  if (valid_b && (!valid_a || records[1].generation > records[0].generation)) {
    chosen = 1U;
  }
  const Record& best = records[chosen];
  if (best.index < floor_) {
    return Error::kRollback;  // replayed journal below the OTP floor
  }

  const usize other = chosen ^ 1U;
  generation_ = best.generation;
  index_ = best.index;
  reserved_ = best.reserved;
  active_slot_ = static_cast<u32>(chosen);
  auth_path_ = best.auth_path;

  if (!best.committed) {
    // A durable reservation without a commit: the leaf may have been signed.
    // Burn it by committing the advanced index.
    ++generation_;
    const Result<void> rewritten =
        write_slot(other, true, index_, kNoReservation, {});
    if (rewritten.is_err()) {
      return rewritten.error();
    }
    active_slot_ = static_cast<u32>(other);
    reserved_ = kNoReservation;
    ++recoveries_;
    ++burned_;
  } else if (!records[other].valid) {
    // The other slot is torn or was never written. A torn write may have been
    // a reserve for the next leaf, so burn one and rewrite a clean record.
    std::array<u8, kRecordBytes> raw{};
    const Result<void> raw_read = nvm_.read(
        base_offset_ + static_cast<u32>(other) * static_cast<u32>(kRecordBytes),
        ByteSpan(raw.data(), raw.size()));
    if (raw_read.is_err()) {
      return raw_read.error();
    }
    if (!all_erased(raw.data(), raw.size())) {
      ++generation_;
      const Result<void> rewritten =
          write_slot(other, true, index_ + 1U, kNoReservation,
                   ConstByteSpan(auth_path_.data(), auth_path_.size()));
      if (rewritten.is_err()) {
        return rewritten.error();
      }
      index_ += 1U;
      active_slot_ = static_cast<u32>(other);
      ++recoveries_;
      ++burned_;
    }
  }
  initialized_ = true;
  return {};
}

Result<void> NvmJournal::provision(u32 initial_index) noexcept {
  if (initialized_) {
    return Error::kInvalidState;
  }
  for (usize slot = 0U; slot < 2U; ++slot) {
    std::array<u8, kRecordBytes> raw{};
    const Result<void> read = nvm_.read(
        base_offset_ + static_cast<u32>(slot) * static_cast<u32>(kRecordBytes),
        ByteSpan(raw.data(), raw.size()));
    if (read.is_err()) {
      return read.error();
    }
    if (!all_erased(raw.data(), raw.size())) {
      return Error::kInvalidState;
    }
  }
  const Result<u32> floor = read_floor();
  if (floor.is_err()) {
    return floor.error();
  }
  floor_ = floor.value();
  if (initial_index < floor_) {
    return Error::kRollback;
  }
  index_ = initial_index;
  generation_ = 0U;
  reserved_ = kNoReservation;
  active_slot_ = 0U;
  const Result<void> written =
      write_slot(0U, true, index_, kNoReservation, {});
  if (written.is_err()) {
    return written.error();
  }
  ++generation_;
  const Result<void> floored = advance_floor();
  if (floored.is_err()) {
    return floored.error();
  }
  initialized_ = true;
  return {};
}

Result<ReservationToken> NvmJournal::reserve() noexcept {
  if (!initialized_ || reserved_ != kNoReservation) {
    return Error::kInvalidState;
  }
  const u32 leaf = index_;
  const u32 slot = active_slot_ ^ 1U;
  const Result<void> written = write_slot(slot, false, leaf + 1U, leaf, {});
  if (written.is_err()) {
    // The NVM may hold a torn reserve: refuse further use until recovery.
    initialized_ = false;
    return written.error();
  }
  ++generation_;
  index_ = leaf + 1U;
  reserved_ = leaf;
  active_slot_ = slot;
  return ReservationToken(leaf, generation_);
}

Result<void> NvmJournal::commit(ReservationToken&& token,
                                ConstByteSpan auth_path) noexcept {
  if (!initialized_ || !token.is_valid() || token.index() != reserved_ ||
      token.generation() != generation_) {
    return Error::kInvalidState;
  }
  const Result<void> written =
      write_slot(active_slot_, true, index_, kNoReservation, auth_path);
  if (written.is_err()) {
    return written.error();
  }
  ++generation_;
  reserved_ = kNoReservation;
  for (usize pos = 0U; pos < auth_path_.size(); ++pos) {
    auth_path_[pos] = (pos < auth_path.size()) ? auth_path[pos] : 0U;
  }
  token.invalidate();
  return advance_floor();
}

void NvmJournal::abort(ReservationToken& token) noexcept {
  if (!token.is_valid() || token.index() != reserved_) {
    return;
  }
  const Result<void> written =
      write_slot(active_slot_, true, index_, kNoReservation,
                 ConstByteSpan(auth_path_.data(), auth_path_.size()));
  if (written.is_ok()) {
    ++generation_;
    reserved_ = kNoReservation;
  }
  token.invalidate();
}

}  // namespace crypto
}  // namespace pqfw
