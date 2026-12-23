#ifndef PQFW_BOOT_DEVICE_LIFECYCLE_HPP
#define PQFW_BOOT_DEVICE_LIFECYCLE_HPP

// Device lifecycle, debug lockdown and the production fuse over OTP.
//
// Three one-way fuse words (relative to a caller-provided OTP base):
//
//   +0  lifecycle state, thermometer coded: value N has the low N bits set.
//       Manufacturing(0) -> Provisioned(1) -> Operational(2) -> Rma(3)
//       -> EndOfLife(4). A word that is not a valid thermometer code is
//       damaged and fails closed. Transitions are forward-only and table
//       driven; every burn is read back.
//   +1  debug lock: bit 0. Once burned, debug access is permanently off.
//   +2  production: bit 0. Once burned, fault-injection hooks are refused.
//
// Policy:
//   - entering Operational requires the debug lock to be burned first;
//   - production mode requires the debug lock and at least Provisioned;
//   - fault injection is allowed only before production, in Manufacturing or
//     Provisioned, and never while operational;
//   - a damaged fuse word poisons the instance (kIntegrityFailed) and only a
//     zeroize + reset can recover.
//
// The OTP is the host-simulation one-way array in tests; on silicon these are
// eFuses. The state is re-read from OTP on every query, so an in-RAM copy is
// never trusted alone.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace boot {

enum class DeviceLifecycleState : u8 {
  kManufacturing = 0,
  kProvisioned = 1,
  kOperational = 2,
  kRma = 3,
  kEndOfLife = 4,
};

inline constexpr u32 kLifecycleMaxState =
    static_cast<u32>(DeviceLifecycleState::kEndOfLife);

[[nodiscard]] const char* lifecycle_state_name(DeviceLifecycleState state) noexcept;

class DeviceLifecycle {
 public:
  static constexpr u32 kLifecycleWord = 0U;
  static constexpr u32 kDebugLockWord = 1U;
  static constexpr u32 kProductionWord = 2U;

  DeviceLifecycle(hal::IOtp& otp, u32 word_base) noexcept;

  DeviceLifecycle(const DeviceLifecycle&) = delete;
  DeviceLifecycle& operator=(const DeviceLifecycle&) = delete;
  DeviceLifecycle(DeviceLifecycle&&) = delete;
  DeviceLifecycle& operator=(DeviceLifecycle&&) = delete;
  ~DeviceLifecycle() = default;

  [[nodiscard]] static constexpr u32 encode_state(u32 value) noexcept {
    return low_mask32(value);
  }
  [[nodiscard]] static constexpr u32 decode_state(u32 word) noexcept {
    return popcount32(word);
  }
  [[nodiscard]] static constexpr bool is_valid_lifecycle_word(u32 word) noexcept {
    const u32 decoded = decode_state(word);
    return decoded <= kLifecycleMaxState && word == encode_state(decoded);
  }
  [[nodiscard]] static bool is_allowed_transition(DeviceLifecycleState from,
                                                  DeviceLifecycleState to) noexcept;

  // Reads and validates all three fuse words.
  [[nodiscard]] Result<void> initialize() noexcept;

  [[nodiscard]] Result<DeviceLifecycleState> state() const noexcept;
  [[nodiscard]] Result<void> advance_to(DeviceLifecycleState next) noexcept;

  // Burns the debug-lock fuse and verifies it. One-way.
  [[nodiscard]] Result<void> lock_debug() noexcept;
  [[nodiscard]] Result<bool> debug_locked() const noexcept;
  [[nodiscard]] Result<void> require_debug_locked() const noexcept;

  // Burns the production fuse. Requires the debug lock and at least
  // Provisioned state.
  [[nodiscard]] Result<void> enter_production() noexcept;
  [[nodiscard]] Result<bool> production() const noexcept;

  // True only when the platform may expose fault-injection hooks.
  [[nodiscard]] Result<bool> fault_injection_allowed() const noexcept;

  [[nodiscard]] bool poisoned() const noexcept { return poisoned_; }

 private:
  [[nodiscard]] Result<u32> read_word(u32 relative) const noexcept;
  [[nodiscard]] Result<void> burn_bit(u32 relative, u32 bit) noexcept;
  void poison() noexcept { poisoned_ = true; }

  hal::IOtp& otp_;
  u32 word_base_;
  bool initialized_;
  bool poisoned_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_DEVICE_LIFECYCLE_HPP
