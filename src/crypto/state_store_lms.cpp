#include "pqfw/crypto/state_store_lms.hpp"

#include <array>

#include "pqfw/core/crc32c.hpp"

namespace pqfw {
namespace crypto {

namespace {

constexpr u32 kRecordMagic = 0x4C4D5353U;  // "LMSS"
constexpr usize kMagicOffset = 0U;
constexpr usize kIndexOffset = 4U;
constexpr usize kInvertedOffset = 8U;
constexpr usize kCrcOffset = 12U;

}  // namespace

LmsStateStore::LmsStateStore(hal::INvm& nvm, u32 record_offset) noexcept
    : nvm_(nvm), record_offset_(record_offset), committed_(0U),
      committed_inverted_(0xFFFFFFFFU), reserved_(0U),
      state_(LmsStoreState::kUninitialized) {}

Result<void> LmsStateStore::read_record(u32& index, bool& valid) noexcept {
  std::array<u8, kRecordBytes> bytes{};
  const Result<void> read =
      nvm_.read(record_offset_, ByteSpan(bytes.data(), bytes.size()));
  if (read.is_err()) {
    return read.error();
  }
  valid = false;
  const u32 magic = read_be32(bytes.data() + kMagicOffset);
  if (magic != kRecordMagic) {
    // An erased record is a fresh store; anything else is damaged and must
    // retire the key slot rather than reset the index to zero.
    for (usize byte_index = 0U; byte_index < bytes.size(); ++byte_index) {
      if (bytes[byte_index] != 0xFFU) {
        return Error::kIntegrityFailed;
      }
    }
    index = 0U;
    return {};
  }
  const u32 stored_index = read_be32(bytes.data() + kIndexOffset);
  const u32 stored_inverted = read_be32(bytes.data() + kInvertedOffset);
  const u32 stored_crc = read_be32(bytes.data() + kCrcOffset);
  const u32 computed_crc = crc32c(ConstByteSpan(bytes.data(), kCrcOffset));
  if (stored_inverted != ~stored_index || stored_crc != computed_crc) {
    return Error::kIntegrityFailed;
  }
  index = stored_index;
  valid = true;
  return {};
}

Result<void> LmsStateStore::write_record(u32 index) noexcept {
  std::array<u8, kRecordBytes> bytes{};
  write_be32(bytes.data() + kMagicOffset, kRecordMagic);
  write_be32(bytes.data() + kIndexOffset, index);
  write_be32(bytes.data() + kInvertedOffset, ~index);
  write_be32(bytes.data() + kCrcOffset,
             crc32c(ConstByteSpan(bytes.data(), kCrcOffset)));
  return nvm_.write(record_offset_, ConstByteSpan(bytes.data(), bytes.size()));
}

Result<void> LmsStateStore::initialize() noexcept {
  u32 index = 0U;
  bool valid = false;
  const Result<void> read = read_record(index, valid);
  if (read.is_err()) {
    state_ = LmsStoreState::kRetired;
    return read.error();
  }
  if (!valid) {
    committed_ = 0U;
    committed_inverted_ = 0xFFFFFFFFU;
    state_ = LmsStoreState::kIdle;
    return {};
  }
  committed_ = index;
  committed_inverted_ = ~index;
  state_ = LmsStoreState::kCommitted;
  return {};
}

Result<void> LmsStateStore::reserve_next() noexcept {
  if (state_ != LmsStoreState::kIdle && state_ != LmsStoreState::kCommitted) {
    return Error::kInvalidState;
  }
  if (!is_consistent()) {
    state_ = LmsStoreState::kRetired;
    return Error::kIntegrityFailed;
  }
  if (committed_ == 0xFFFFFFFFU) {
    state_ = LmsStoreState::kRetired;
    return Error::kOverflow;
  }
  reserved_ = committed_ + 1U;
  state_ = LmsStoreState::kReserved;
  return {};
}

Result<void> LmsStateStore::burn() noexcept {
  if (state_ != LmsStoreState::kReserved) {
    return Error::kInvalidState;
  }
  const Result<void> written = write_record(reserved_);
  if (written.is_err()) {
    abort();
    return written.error();
  }
  const Result<void> synced = nvm_.sync();
  if (synced.is_err()) {
    abort();
    return synced.error();
  }
  state_ = LmsStoreState::kBurned;
  return {};
}

Result<void> LmsStateStore::commit() noexcept {
  if (state_ != LmsStoreState::kBurned) {
    return Error::kInvalidState;
  }
  u32 index = 0U;
  bool valid = false;
  const Result<void> read = read_record(index, valid);
  if (read.is_err() || !valid || index <= committed_) {
    abort();
    return Error::kIntegrityFailed;
  }
  committed_ = index;
  committed_inverted_ = ~index;
  state_ = LmsStoreState::kCommitted;
  return {};
}

void LmsStateStore::abort() noexcept {
  committed_inverted_ = committed_;  // deliberately inconsistent
  state_ = LmsStoreState::kRetired;
}

}  // namespace crypto
}  // namespace pqfw
