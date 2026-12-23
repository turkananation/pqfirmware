#ifndef PQFW_BOOT_AB_UPDATE_HPP
#define PQFW_BOOT_AB_UPDATE_HPP

// A/B update with anti-rollback, a recovery image and power-loss safety.
//
// Two metadata copies live in NVM. Each carries a generation and a CRC-32C;
// the valid copy with the highest generation wins, so a torn write of the
// newer copy simply rolls back to the previous committed state. Every mutation
// writes the inactive copy, syncs and verifies the read-back before it becomes
// the newest state.
//
// Slots: A and B hold the application images, Recovery holds the last known
// good image. A newly staged image is Pending with a bounded trial-boot count:
// the boot selects it, and a successful session confirms it. A failed trial
// (or an exhausted count) marks it Failed and falls back to the other
// application slot, then to Recovery. The recovery image is verified by the
// caller with the same ImageVerifier rules; there is no unsigned recovery path.
//
// Anti-rollback: staging is refused when the image SVN is below the OTP floor,
// and the floor is only advanced after the new image has booted successfully.
//
// NVM layout, relative to base_offset:
//   0     metadata copy 0 (kRecordBytes)
//   ...   metadata copy 1 (kRecordBytes)
//   280   image region: slot A, slot B, Recovery (kImageSlotBytes each)
//
// The manager stores metadata only; image bytes are written by the caller into
// image_offset(slot), which is refused for the running slot.

#include <array>

#include "pqfw/boot/anti_rollback.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_nvm.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace boot {

enum class UpdateSlot : u8 {
  kA = 0,
  kB = 1,
  kRecovery = 2,
};

inline constexpr UpdateSlot kNoUpdateSlot = static_cast<UpdateSlot>(0xFFU);

enum class UpdateSlotState : u8 {
  kEmpty = 0,
  kPending = 1,    // staged, on trial
  kConfirmed = 2,  // booted successfully
  kFailed = 3,     // trial failed or exhausted
};

struct UpdateSlotRecord {
  UpdateSlotState state;
  u32 svn;
  u8 trial_boots;
  std::array<u8, pqfw::kHashBytes> digest;
};

class AbUpdateManager {
 public:
  static constexpr u32 kMagic = 0x4142'4D44U;  // "ABMD"
  static constexpr u32 kVersion = 1U;
  static constexpr usize kSlotRecords = 3U;
  static constexpr usize kSlotRecordBytes = 40U;
  static constexpr usize kCopies = 2U;
  static constexpr usize kRecordBytes = 16U + kSlotRecords * kSlotRecordBytes + 4U;
  static constexpr u32 kMetadataBytes =
      static_cast<u32>(kCopies * kRecordBytes);
  static constexpr u32 kImageSlotBytes = 1024U;
  // Two metadata copies, then the three image regions.
  static constexpr u32 kImageRegionOffset = static_cast<u32>(kMetadataBytes);
  static constexpr u8 kMaxTrialBoots = 2U;

  AbUpdateManager(hal::INvm& nvm, AntiRollback& svn, u32 base_offset) noexcept;

  AbUpdateManager(const AbUpdateManager&) = delete;
  AbUpdateManager& operator=(const AbUpdateManager&) = delete;
  AbUpdateManager(AbUpdateManager&&) = delete;
  AbUpdateManager& operator=(AbUpdateManager&&) = delete;
  ~AbUpdateManager() = default;

  // Loads the newest valid metadata copy. A blank store is a valid empty state.
  // A store whose copies are both corrupt fails closed (kIntegrityFailed).
  [[nodiscard]] Result<void> initialize() noexcept;

  // Chooses the slot to boot. A Pending slot consumes one trial boot; an
  // exhausted trial is marked Failed. Falls back to the other confirmed slot,
  // then Recovery. kNotFound when nothing is bootable.
  [[nodiscard]] Result<UpdateSlot> select_boot_slot() noexcept;

  // Marks the trial slot Confirmed and advances the OTP floor to its SVN.
  [[nodiscard]] Result<void> confirm_boot(UpdateSlot slot) noexcept;

  // Marks the trial slot Failed and switches to the fallback slot (the other
  // confirmed application slot, then Recovery). kNotFound when no fallback
  // exists.
  [[nodiscard]] Result<UpdateSlot> fail_boot(UpdateSlot slot) noexcept;

  // Stages `svn`/`digest` into `target`. Refused for the running slot, for an
  // SVN below the anti-rollback floor, and when the metadata cannot be made
  // durable. The active slot is unchanged until activate_staged().
  [[nodiscard]] Result<void> stage_update(UpdateSlot target, u32 svn,
                                          ConstByteSpan digest) noexcept;

  // Switches the active slot to a Pending slot and persists.
  [[nodiscard]] Result<void> activate_staged() noexcept;

  // Invalidates a slot record (for example an image that failed verification
  // before boot).
  [[nodiscard]] Result<void> invalidate(UpdateSlot slot) noexcept;

  // Selects Recovery explicitly, if it is confirmed.
  [[nodiscard]] Result<UpdateSlot> rollback_to_recovery() noexcept;

  [[nodiscard]] UpdateSlot active_slot() const noexcept { return metadata_.active; }
  [[nodiscard]] const UpdateSlotRecord& record(UpdateSlot slot) const noexcept;
  [[nodiscard]] u32 generation() const noexcept { return metadata_.generation; }
  [[nodiscard]] bool initialized() const noexcept { return initialized_; }
  [[nodiscard]] u32 write_attempts() const noexcept { return write_attempts_; }
  [[nodiscard]] u32 recoveries() const noexcept { return recoveries_; }

  // Byte offset of a slot's image region in the NVM. Writing the running
  // slot's image is refused by the update flow, not by this pure computation.
  [[nodiscard]] u32 image_offset(UpdateSlot slot) const noexcept;

 private:
  struct Metadata {
    u32 generation;
    UpdateSlot active;
    std::array<UpdateSlotRecord, kSlotRecords> slots;
  };

  [[nodiscard]] static usize slot_index(UpdateSlot slot) noexcept;
  [[nodiscard]] Result<Metadata> read_copy(usize copy) const noexcept;
  [[nodiscard]] Result<void> persist(const Metadata& metadata) noexcept;
  [[nodiscard]] Result<UpdateSlot> fallback_slot() const noexcept;
  void adopt(const Metadata& metadata) noexcept;

  hal::INvm& nvm_;
  AntiRollback& svn_;
  u32 base_offset_;
  Metadata metadata_;
  usize newest_copy_;
  u32 write_attempts_;
  u32 recoveries_;
  bool initialized_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_AB_UPDATE_HPP
