#ifndef PQFW_CRYPTO_KEY_SLOT_TABLE_HPP
#define PQFW_CRYPTO_KEY_SLOT_TABLE_HPP

// Fixed key-slot table.
//
// Handles are one-based indices; zero is never a valid handle. A slot moves
// Free -> Active -> Retired, and only a retired (zeroized) slot can return to
// Free. There is no dynamic growth.

#include <array>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace crypto {

enum class KeySlotState : u8 {
  kFree = 0,
  kActive = 1,
  kRetired = 2,
};

struct KeySlot {
  u32 handle;
  u32 algorithm;
  KeySlotState state;
};

class KeySlotTable {
 public:
  static constexpr usize kSlots = pqfw::kMaxKeySlots;

  constexpr KeySlotTable() noexcept : slots_{}, active_(0U) {}

  KeySlotTable(const KeySlotTable&) = delete;
  KeySlotTable& operator=(const KeySlotTable&) = delete;
  KeySlotTable(KeySlotTable&&) = delete;
  KeySlotTable& operator=(KeySlotTable&&) = delete;
  ~KeySlotTable() = default;

  // Returns a non-zero handle.
  [[nodiscard]] Result<u32> allocate(u32 algorithm) noexcept;

  [[nodiscard]] Result<void> retire(u32 handle) noexcept;

  // Releases a retired slot back to the free pool. Refused for active slots.
  [[nodiscard]] Result<void> release(u32 handle) noexcept;

  [[nodiscard]] Result<const KeySlot*> lookup(u32 handle) const noexcept;

  [[nodiscard]] usize active_count() const noexcept { return active_; }

 private:
  [[nodiscard]] Result<usize> index_of(u32 handle) const noexcept;

  std::array<KeySlot, kSlots> slots_;
  usize active_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_KEY_SLOT_TABLE_HPP
