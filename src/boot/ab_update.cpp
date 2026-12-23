#include "pqfw/boot/ab_update.hpp"

#include "pqfw/core/crc32c.hpp"

namespace pqfw {
namespace boot {

namespace {

constexpr usize kMagicOffset = 0U;
constexpr usize kVersionOffset = 4U;
constexpr usize kGenerationOffset = 8U;
constexpr usize kActiveOffset = 12U;
constexpr usize kSlotsOffset = 16U;
constexpr usize kCrcOffset = AbUpdateManager::kRecordBytes - 4U;

constexpr usize kStateOffset = 0U;
constexpr usize kSvnOffset = 1U;
constexpr usize kTrialsOffset = 5U;
constexpr usize kDigestOffset = 8U;

bool slot_is_valid(UpdateSlot slot) noexcept {
  return static_cast<u8>(slot) < AbUpdateManager::kSlotRecords;
}

}  // namespace

AbUpdateManager::AbUpdateManager(hal::INvm& nvm, AntiRollback& svn,
                                 u32 base_offset) noexcept
    : nvm_(nvm),
      svn_(svn),
      base_offset_(base_offset),
      metadata_{},
      newest_copy_(1U),
      write_attempts_(0U),
      recoveries_(0U),
      initialized_(false) {
  metadata_.generation = 0U;
  metadata_.active = kNoUpdateSlot;
  for (auto& record : metadata_.slots) {
    record = UpdateSlotRecord{UpdateSlotState::kEmpty, 0U, 0U, {}};
  }
}

usize AbUpdateManager::slot_index(UpdateSlot slot) noexcept {
  return static_cast<usize>(slot);
}

Result<AbUpdateManager::Metadata> AbUpdateManager::read_copy(
    usize copy) const noexcept {
  std::array<u8, kRecordBytes> raw{};
  const u32 offset = base_offset_ + static_cast<u32>(copy * kRecordBytes);
  const Result<void> read =
      nvm_.read(offset, ByteSpan(raw.data(), raw.size()));
  if (read.is_err()) {
    return read.error();
  }
  const ConstByteSpan bytes(raw.data(), raw.size());
  const Result<u32> magic = read_be32(bytes, kMagicOffset);
  const Result<u32> version = read_be32(bytes, kVersionOffset);
  const Result<u32> generation = read_be32(bytes, kGenerationOffset);
  const Result<u32> active = read_be32(bytes, kActiveOffset);
  const Result<u32> crc = read_be32(bytes, kCrcOffset);
  if (magic.is_err() || version.is_err() || generation.is_err() ||
      active.is_err() || crc.is_err()) {
    return Error::kInvalidLength;
  }
  if (magic.value() != kMagic || version.value() != kVersion) {
    return Error::kInvalidArgument;
  }
  if (crc32c(ConstByteSpan(bytes.data(), kCrcOffset)) != crc.value()) {
    return Error::kCrcMismatch;
  }
  Metadata metadata{};
  metadata.generation = generation.value();
  metadata.active = static_cast<UpdateSlot>(active.value());
  if (static_cast<u32>(metadata.active) != static_cast<u32>(kNoUpdateSlot) &&
      !slot_is_valid(metadata.active)) {
    return Error::kInvalidArgument;
  }
  for (usize index = 0U; index < kSlotRecords; ++index) {
    const usize base = kSlotsOffset + (index * kSlotRecordBytes);
    const u8 state = bytes[base + kStateOffset];
    if (state > static_cast<u8>(UpdateSlotState::kFailed)) {
      return Error::kInvalidArgument;
    }
    UpdateSlotRecord& record = metadata.slots[index];
    record.state = static_cast<UpdateSlotState>(state);
    record.svn = read_be32(bytes, base + kSvnOffset).value();
    record.trial_boots = bytes[base + kTrialsOffset];
    for (usize byte = 0U; byte < pqfw::kHashBytes; ++byte) {
      record.digest[byte] = bytes[base + kDigestOffset + byte];
    }
  }
  return metadata;
}

Result<void> AbUpdateManager::persist(const Metadata& proposed) noexcept {
  Metadata next = proposed;
  next.generation = metadata_.generation + 1U;
  // The inactive copy is overwritten: the newest committed copy survives a
  // torn write.
  const usize copy = (newest_copy_ == 0U) ? 1U : 0U;
  std::array<u8, kRecordBytes> raw{};
  const ByteSpan bytes(raw.data(), raw.size());
  Result<void> written = write_be32(bytes, kMagicOffset, kMagic);
  if (written.is_err()) {
    return written;
  }
  written = write_be32(bytes, kVersionOffset, kVersion);
  if (written.is_err()) {
    return written;
  }
  written = write_be32(bytes, kGenerationOffset, next.generation);
  if (written.is_err()) {
    return written;
  }
  written = write_be32(bytes, kActiveOffset, static_cast<u32>(next.active));
  if (written.is_err()) {
    return written;
  }
  for (usize index = 0U; index < kSlotRecords; ++index) {
    const usize base = kSlotsOffset + (index * kSlotRecordBytes);
    const UpdateSlotRecord& record = next.slots[index];
    bytes[base + kStateOffset] = static_cast<u8>(record.state);
    written = write_be32(bytes, base + kSvnOffset, record.svn);
    if (written.is_err()) {
      return written;
    }
    bytes[base + kTrialsOffset] = record.trial_boots;
    for (usize byte = 0U; byte < pqfw::kHashBytes; ++byte) {
      bytes[base + kDigestOffset + byte] = record.digest[byte];
    }
  }
  written = write_be32(bytes, kCrcOffset,
                       crc32c(ConstByteSpan(bytes.data(), kCrcOffset)));
  if (written.is_err()) {
    return written;
  }

  ++write_attempts_;
  const u32 offset = base_offset_ + static_cast<u32>(copy * kRecordBytes);
  const Result<void> store =
      nvm_.write(offset, ConstByteSpan(raw.data(), raw.size()));
  if (store.is_err()) {
    return store.error();
  }
  const Result<void> synced = nvm_.sync();
  if (synced.is_err()) {
    return synced.error();
  }
  // Read back: a write that did not survive is not committed state.
  const Result<Metadata> verified = read_copy(copy);
  if (verified.is_err()) {
    return Error::kIntegrityFailed;
  }
  if (verified.value().generation != next.generation) {
    return Error::kIntegrityFailed;
  }
  newest_copy_ = copy;
  metadata_ = next;
  return {};
}

Result<void> AbUpdateManager::initialize() noexcept {
  const Result<Metadata> first = read_copy(0U);
  const Result<Metadata> second = read_copy(1U);
  if (first.is_err() && second.is_err()) {
    // A blank store is a valid empty state; anything else fails closed and
    // leaves the instance uninitialized.
    std::array<u8, 2U * kRecordBytes> raw{};
    const Result<void> read =
        nvm_.read(base_offset_, ByteSpan(raw.data(), raw.size()));
    bool blank = read.is_ok();
    for (usize index = 0U; blank && index < raw.size(); ++index) {
      blank = raw[index] == 0xFFU;
    }
    if (!blank) {
      return Error::kIntegrityFailed;
    }
    initialized_ = true;
    newest_copy_ = 1U;
    return {};
  }
  if (first.is_ok() && second.is_ok()) {
    if (first.value().generation >= second.value().generation) {
      metadata_ = first.value();
      newest_copy_ = 0U;
    } else {
      metadata_ = second.value();
      newest_copy_ = 1U;
    }
    initialized_ = true;
    return {};
  }
  // Exactly one copy survived: a torn write was rolled back.
  ++recoveries_;
  if (first.is_ok()) {
    metadata_ = first.value();
    newest_copy_ = 0U;
  } else {
    metadata_ = second.value();
    newest_copy_ = 1U;
  }
  initialized_ = true;
  return {};
}

Result<UpdateSlot> AbUpdateManager::fallback_slot() const noexcept {
  for (usize index = 0U; index < 2U; ++index) {
    const UpdateSlot slot = static_cast<UpdateSlot>(index);
    if (slot != metadata_.active &&
        metadata_.slots[index].state == UpdateSlotState::kConfirmed) {
      return slot;
    }
  }
  if (metadata_.slots[slot_index(UpdateSlot::kRecovery)].state ==
      UpdateSlotState::kConfirmed) {
    return UpdateSlot::kRecovery;
  }
  return Error::kNotFound;
}

Result<UpdateSlot> AbUpdateManager::select_boot_slot() noexcept {
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  if (metadata_.active != kNoUpdateSlot &&
      slot_is_valid(metadata_.active)) {
    const UpdateSlotRecord& current =
        metadata_.slots[slot_index(metadata_.active)];
    if (current.state == UpdateSlotState::kConfirmed) {
      return metadata_.active;
    }
    if (current.state == UpdateSlotState::kPending) {
      Metadata next = metadata_;
      UpdateSlotRecord& record = next.slots[slot_index(metadata_.active)];
      if (record.trial_boots > 0U) {
        --record.trial_boots;
        const Result<void> persisted = persist(next);
        if (persisted.is_err()) {
          return persisted.error();
        }
        return metadata_.active;
      }
      record.state = UpdateSlotState::kFailed;
      const Result<void> persisted = persist(next);
      if (persisted.is_err()) {
        return persisted.error();
      }
    }
  }
  const Result<UpdateSlot> fallback = fallback_slot();
  if (fallback.is_err()) {
    return fallback.error();
  }
  Metadata next = metadata_;
  next.active = fallback.value();
  const Result<void> persisted = persist(next);
  if (persisted.is_err()) {
    return persisted.error();
  }
  return fallback.value();
}

Result<void> AbUpdateManager::confirm_boot(UpdateSlot slot) noexcept {
  if (!initialized_ || !slot_is_valid(slot)) {
    return Error::kInvalidArgument;
  }
  if (metadata_.slots[slot_index(slot)].state != UpdateSlotState::kPending) {
    return Error::kInvalidState;
  }
  Metadata next = metadata_;
  UpdateSlotRecord& record = next.slots[slot_index(slot)];
  record.state = UpdateSlotState::kConfirmed;
  record.trial_boots = 0U;
  next.active = slot;
  const u32 svn = record.svn;
  const Result<void> persisted = persist(next);
  if (persisted.is_err()) {
    return persisted.error();
  }
  // The floor advances only after the image booted successfully.
  return svn_.commit(svn);
}

Result<UpdateSlot> AbUpdateManager::fail_boot(UpdateSlot slot) noexcept {
  if (!initialized_ || !slot_is_valid(slot)) {
    return Error::kInvalidArgument;
  }
  if (metadata_.slots[slot_index(slot)].state != UpdateSlotState::kPending) {
    return Error::kInvalidState;
  }
  Metadata next = metadata_;
  UpdateSlotRecord& record = next.slots[slot_index(slot)];
  record.state = UpdateSlotState::kFailed;
  record.trial_boots = 0U;
  const Result<UpdateSlot> fallback = fallback_slot();
  if (fallback.is_ok()) {
    next.active = fallback.value();
  }
  const Result<void> persisted = persist(next);
  if (persisted.is_err()) {
    return persisted.error();
  }
  return fallback;
}

Result<void> AbUpdateManager::stage_update(UpdateSlot target, u32 svn,
                                           ConstByteSpan digest) noexcept {
  if (!initialized_ || !slot_is_valid(target)) {
    return Error::kInvalidArgument;
  }
  if (digest.size() != pqfw::kHashBytes) {
    return Error::kInvalidLength;
  }
  if (metadata_.active == target) {
    return Error::kInvalidState;  // never overwrite the running image
  }
  const Result<void> rollback = svn_.check(svn);
  if (rollback.is_err()) {
    return rollback.error();
  }
  Metadata next = metadata_;
  UpdateSlotRecord& record = next.slots[slot_index(target)];
  record.state = UpdateSlotState::kPending;
  record.svn = svn;
  record.trial_boots = kMaxTrialBoots;
  for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
    record.digest[index] = digest[index];
  }
  return persist(next);
}

Result<void> AbUpdateManager::activate_staged() noexcept {
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  for (usize index = 0U; index < kSlotRecords; ++index) {
    if (metadata_.slots[index].state == UpdateSlotState::kPending) {
      Metadata next = metadata_;
      next.active = static_cast<UpdateSlot>(index);
      return persist(next);
    }
  }
  return Error::kNotFound;
}

Result<void> AbUpdateManager::invalidate(UpdateSlot slot) noexcept {
  if (!initialized_ || !slot_is_valid(slot)) {
    return Error::kInvalidArgument;
  }
  Metadata next = metadata_;
  UpdateSlotRecord& record = next.slots[slot_index(slot)];
  record.state = UpdateSlotState::kEmpty;
  record.svn = 0U;
  record.trial_boots = 0U;
  for (auto& byte : record.digest) {
    byte = 0U;
  }
  if (next.active == slot) {
    next.active = kNoUpdateSlot;
  }
  return persist(next);
}

Result<UpdateSlot> AbUpdateManager::rollback_to_recovery() noexcept {
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  if (metadata_.slots[slot_index(UpdateSlot::kRecovery)].state !=
      UpdateSlotState::kConfirmed) {
    return Error::kNotFound;
  }
  Metadata next = metadata_;
  next.active = UpdateSlot::kRecovery;
  const Result<void> persisted = persist(next);
  if (persisted.is_err()) {
    return persisted.error();
  }
  return UpdateSlot::kRecovery;
}

const UpdateSlotRecord& AbUpdateManager::record(UpdateSlot slot) const noexcept {
  if (!slot_is_valid(slot)) {
    trap();
  }
  return metadata_.slots[slot_index(slot)];
}

u32 AbUpdateManager::image_offset(UpdateSlot slot) const noexcept {
  return base_offset_ + kImageRegionOffset +
         static_cast<u32>(slot_index(slot)) * kImageSlotBytes;
}

}  // namespace boot
}  // namespace pqfw
