#include "pqfw/crypto/key_slot_table.hpp"

namespace pqfw {
namespace crypto {

Result<usize> KeySlotTable::index_of(u32 handle) const noexcept {
  if (handle == 0U) {
    return Error::kInvalidArgument;
  }
  const usize index = static_cast<usize>(handle - 1U);
  if (index >= kSlots) {
    return Error::kOutOfRange;
  }
  return index;
}

Result<u32> KeySlotTable::allocate(u32 algorithm) noexcept {
  for (usize index = 0U; index < kSlots; ++index) {
    if (slots_[index].state == KeySlotState::kFree) {
      const u32 handle = static_cast<u32>(index) + 1U;
      slots_[index] = KeySlot{handle, algorithm, KeySlotState::kActive};
      ++active_;
      return handle;
    }
  }
  return Error::kOutOfRange;
}

Result<void> KeySlotTable::retire(u32 handle) noexcept {
  const Result<usize> index = index_of(handle);
  if (index.is_err()) {
    return index.error();
  }
  KeySlot& slot = slots_[index.value()];
  if (slot.state != KeySlotState::kActive) {
    return Error::kInvalidState;
  }
  slot.state = KeySlotState::kRetired;
  if (active_ != 0U) {
    --active_;
  }
  return {};
}

Result<void> KeySlotTable::release(u32 handle) noexcept {
  const Result<usize> index = index_of(handle);
  if (index.is_err()) {
    return index.error();
  }
  KeySlot& slot = slots_[index.value()];
  if (slot.state != KeySlotState::kRetired) {
    return Error::kInvalidState;
  }
  slot = KeySlot{0U, 0U, KeySlotState::kFree};
  return {};
}

Result<const KeySlot*> KeySlotTable::lookup(u32 handle) const noexcept {
  const Result<usize> index = index_of(handle);
  if (index.is_err()) {
    return index.error();
  }
  const KeySlot& slot = slots_[index.value()];
  if (slot.state != KeySlotState::kActive) {
    return Error::kInvalidState;
  }
  return &slot;
}

}  // namespace crypto
}  // namespace pqfw
