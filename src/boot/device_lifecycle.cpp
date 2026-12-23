#include "pqfw/boot/device_lifecycle.hpp"

namespace pqfw {
namespace boot {

namespace {

constexpr u32 kDebugLockBit = 1U << 0U;
constexpr u32 kProductionBit = 1U << 0U;

}  // namespace

const char* lifecycle_state_name(DeviceLifecycleState state) noexcept {
  switch (state) {
    case DeviceLifecycleState::kManufacturing:
      return "manufacturing";
    case DeviceLifecycleState::kProvisioned:
      return "provisioned";
    case DeviceLifecycleState::kOperational:
      return "operational";
    case DeviceLifecycleState::kRma:
      return "rma";
    case DeviceLifecycleState::kEndOfLife:
      return "end-of-life";
  }
  return "unknown";
}

DeviceLifecycle::DeviceLifecycle(hal::IOtp& otp, u32 word_base) noexcept
    : otp_(otp), word_base_(word_base), initialized_(false), poisoned_(false) {}

bool DeviceLifecycle::is_allowed_transition(DeviceLifecycleState from,
                                            DeviceLifecycleState to) noexcept {
  switch (from) {
    case DeviceLifecycleState::kManufacturing:
      return to == DeviceLifecycleState::kProvisioned;
    case DeviceLifecycleState::kProvisioned:
      return to == DeviceLifecycleState::kOperational ||
             to == DeviceLifecycleState::kRma ||
             to == DeviceLifecycleState::kEndOfLife;
    case DeviceLifecycleState::kOperational:
      return to == DeviceLifecycleState::kRma ||
             to == DeviceLifecycleState::kEndOfLife;
    case DeviceLifecycleState::kRma:
      return to == DeviceLifecycleState::kEndOfLife;
    case DeviceLifecycleState::kEndOfLife:
      return false;
  }
  return false;
}

Result<u32> DeviceLifecycle::read_word(u32 relative) const noexcept {
  if (poisoned_) {
    return Error::kFaultLatched;
  }
  return otp_.read_word(word_base_ + relative);
}

Result<void> DeviceLifecycle::initialize() noexcept {
  const Result<u32> lifecycle = read_word(kLifecycleWord);
  const Result<u32> debug = read_word(kDebugLockWord);
  const Result<u32> production = read_word(kProductionWord);
  if (lifecycle.is_err() || debug.is_err() || production.is_err()) {
    poison();
    return Error::kIntegrityFailed;
  }
  if (!is_valid_lifecycle_word(lifecycle.value()) ||
      (debug.value() & ~kDebugLockBit) != 0U ||
      (production.value() & ~kProductionBit) != 0U) {
    poison();
    return Error::kIntegrityFailed;
  }
  initialized_ = true;
  return {};
}

Result<DeviceLifecycleState> DeviceLifecycle::state() const noexcept {
  if (poisoned_) {
    return Error::kFaultLatched;
  }
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  const Result<u32> word = read_word(kLifecycleWord);
  if (word.is_err()) {
    return word.error();
  }
  if (!is_valid_lifecycle_word(word.value())) {
    const_cast<DeviceLifecycle*>(this)->poison();
    return Error::kIntegrityFailed;
  }
  return static_cast<DeviceLifecycleState>(decode_state(word.value()));
}

Result<void> DeviceLifecycle::burn_bit(u32 relative, u32 bit) noexcept {
  if (poisoned_) {
    return Error::kFaultLatched;
  }
  const Result<u32> before = otp_.read_word(word_base_ + relative);
  if (before.is_err()) {
    poison();
    return Error::kIntegrityFailed;
  }
  if ((before.value() & bit) != 0U) {
    return Error::kInvalidState;  // already burned: one-way
  }
  const Result<void> burned = otp_.burn_word(word_base_ + relative, bit);
  if (burned.is_err()) {
    poison();
    return Error::kIntegrityFailed;
  }
  const Result<u32> after = otp_.read_word(word_base_ + relative);
  if (after.is_err() || (after.value() & bit) != bit) {
    poison();
    return Error::kIntegrityFailed;
  }
  return {};
}

Result<void> DeviceLifecycle::advance_to(DeviceLifecycleState next) noexcept {
  const Result<DeviceLifecycleState> current = state();
  if (current.is_err()) {
    return current.error();
  }
  if (!is_allowed_transition(current.value(), next)) {
    return Error::kInvalidState;
  }
  // Operational is only reachable with debug access permanently off.
  if (next == DeviceLifecycleState::kOperational) {
    const Result<bool> locked = debug_locked();
    if (locked.is_err()) {
      return locked.error();
    }
    if (!locked.value()) {
      return Error::kPolicyDenied;
    }
  }
  const u32 target = static_cast<u32>(next);
  const u32 current_value = static_cast<u32>(current.value());
  for (u32 bit = current_value + 1U; bit <= target; ++bit) {
    // Thermometer: every intermediate bit is burned, so a partial advance is
    // still a valid code and can never skip a state.
    const Result<void> burned = burn_bit(kLifecycleWord, 1U << (bit - 1U));
    if (burned.is_err()) {
      return burned;
    }
  }
  const Result<DeviceLifecycleState> reached = state();
  if (reached.is_err() || reached.value() != next) {
    return Error::kIntegrityFailed;
  }
  return {};
}

Result<void> DeviceLifecycle::lock_debug() noexcept {
  if (poisoned_) {
    return Error::kFaultLatched;
  }
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  return burn_bit(kDebugLockWord, kDebugLockBit);
}

Result<bool> DeviceLifecycle::debug_locked() const noexcept {
  const Result<u32> word = read_word(kDebugLockWord);
  if (word.is_err()) {
    return word.error();
  }
  if ((word.value() & ~kDebugLockBit) != 0U) {
    const_cast<DeviceLifecycle*>(this)->poison();
    return Error::kIntegrityFailed;
  }
  return (word.value() & kDebugLockBit) != 0U;
}

Result<void> DeviceLifecycle::require_debug_locked() const noexcept {
  const Result<bool> locked = debug_locked();
  if (locked.is_err()) {
    return locked.error();
  }
  return locked.value() ? Result<void>{} : Result<void>{Error::kPolicyDenied};
}

Result<void> DeviceLifecycle::enter_production() noexcept {
  if (poisoned_) {
    return Error::kFaultLatched;
  }
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  const Result<void> locked = require_debug_locked();
  if (locked.is_err()) {
    return locked;
  }
  const Result<DeviceLifecycleState> current = state();
  if (current.is_err()) {
    return current.error();
  }
  if (current.value() == DeviceLifecycleState::kManufacturing) {
    return Error::kInvalidState;
  }
  return burn_bit(kProductionWord, kProductionBit);
}

Result<bool> DeviceLifecycle::production() const noexcept {
  const Result<u32> word = read_word(kProductionWord);
  if (word.is_err()) {
    return word.error();
  }
  if ((word.value() & ~kProductionBit) != 0U) {
    const_cast<DeviceLifecycle*>(this)->poison();
    return Error::kIntegrityFailed;
  }
  return (word.value() & kProductionBit) != 0U;
}

Result<bool> DeviceLifecycle::fault_injection_allowed() const noexcept {
  const Result<bool> is_production = production();
  if (is_production.is_err()) {
    return is_production.error();
  }
  if (is_production.value()) {
    return false;
  }
  const Result<DeviceLifecycleState> current = state();
  if (current.is_err()) {
    return current.error();
  }
  return current.value() == DeviceLifecycleState::kManufacturing ||
         current.value() == DeviceLifecycleState::kProvisioned;
}

}  // namespace boot
}  // namespace pqfw
