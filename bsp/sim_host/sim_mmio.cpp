#include "sim_mmio.hpp"

namespace pqfw {
namespace bsp {

SimMmio::SimMmio() noexcept
    : window_{}, keys_{}, key_stage_{}, key_committed_{}, key_index_(0U),
      key_cursor_(0U), zeroize_requested_(false), faults_(0U),
      zeroize_strobes_(0U), tamper_latched_(0U), watchdog_elapsed_(0U),
      watchdog_kicks_(0U), watchdog_violations_(0U), watchdog_expected_(0U),
      watchdog_expired_(false), fault_inject_armed_(false),
      fault_inject_latch_(0U), production_locked_(true),
      doorbells_{} {
  const u32 magic_index = reserved_absolute(abi::hal_regs::kReservedMagic) /
                          static_cast<u32>(sizeof(u32));
  window_[magic_index] = abi::hal_regs::kReservedMagicValue;
}

Result<usize> SimMmio::index_of(u32 offset, u32 access_bytes) const noexcept {
  if ((offset % 4U) != 0U) {
    return Error::kInvalidArgument;
  }
  if (offset > kWindowBytes || access_bytes > kWindowBytes - offset) {
    return Error::kOutOfRange;
  }
  return static_cast<usize>(offset / 4U);
}

Result<u32> SimMmio::read32(u32 offset) const noexcept {
  const Result<usize> index = index_of(offset, 4U);
  if (index.is_err()) {
    latch(SimFault::kBus);
    return index.error();
  }
  if (offset == csr_absolute(abi::hal_regs::kCsrVersion)) {
    return abi::kVersionValue;
  }
  if (offset == reserved_absolute(abi::hal_regs::kReservedMagic)) {
    return abi::hal_regs::kReservedMagicValue;
  }
  if (offset == key_vault_absolute(abi::hal_regs::kKeyVaultData)) {
    latch(SimFault::kPolicy);
    return Error::kPolicyDenied;  // write-only register
  }
  // Write-only and policy registers.
  if (offset == csr_absolute(abi::hal_regs::kZeroizeTrigger) ||
      offset == csr_absolute(abi::hal_regs::kWatchdogKick)) {
    return 0U;
  }
  if (offset == csr_absolute(abi::hal_regs::kTamperStatus)) {
    return tamper_latched_;
  }
  if (offset == csr_absolute(abi::hal_regs::kFaultInjectDiag)) {
    return production_locked_ ? 0U : fault_inject_latch_;
  }
  if (offset == csr_absolute(abi::hal_regs::kH2dHeadDoorbell)) {
    return doorbells_[kH2dHead].value;
  }
  if (offset == csr_absolute(abi::hal_regs::kH2dTailDoorbell)) {
    return doorbells_[kH2dTail].value;
  }
  if (offset == mailbox_absolute(abi::hal_regs::kD2hHeadDoorbell)) {
    return doorbells_[kD2hHead].value;
  }
  if (offset == mailbox_absolute(abi::hal_regs::kD2hTailDoorbell)) {
    return doorbells_[kD2hTail].value;
  }
  return window_[index.value()];
}

Result<void> SimMmio::write32(u32 offset, u32 value) noexcept {
  const Result<usize> index = index_of(offset, 4U);
  if (index.is_err()) {
    latch(SimFault::kBus);
    return index.error();
  }
  if (offset == csr_absolute(abi::hal_regs::kCsrVersion) ||
      offset == reserved_absolute(abi::hal_regs::kReservedMagic)) {
    latch(SimFault::kPolicy);
    return Error::kPolicyDenied;
  }
  if (offset == key_vault_absolute(abi::hal_regs::kKeyVaultData)) {
    key_stage_[key_cursor_] = value;
    key_cursor_ = (key_cursor_ + 1U) % static_cast<u32>(kKeyWords);
    return {};
  }
  if (offset == key_vault_absolute(abi::hal_regs::kKeyVaultIndex)) {
    key_index_ = value % static_cast<u32>(kKeySlots);
    window_[index.value()] = value;
    return {};
  }
  if (offset == key_vault_absolute(abi::hal_regs::kKeyVaultCommit)) {
    window_[index.value()] = value;
    if (value != 0U) {
      keys_[key_index_] = key_stage_;
      key_committed_[key_index_] = true;
    }
    return {};
  }
  if (offset == key_vault_absolute(abi::hal_regs::kKeyVaultZeroize)) {
    window_[index.value()] = value;
    if (value == abi::hal_regs::kKeyVaultZeroizeStrobe) {
      zeroize_keys();
      zeroize_requested_ = true;
      ++zeroize_strobes_;
    }
    return {};
  }
  if (offset == csr_absolute(abi::hal_regs::kCsrCtrl)) {
    window_[index.value()] = value;
    if ((value & abi::hal_regs::kCtrlZeroize) != 0U) {
      zeroize_keys();
      zeroize_requested_ = true;
      ++zeroize_strobes_;
    }
    return {};
  }
  if (offset == csr_absolute(abi::hal_regs::kTamperStatus)) {
    // Write one to clear; bits outside the implemented mask are ignored.
    tamper_latched_ &= ~(value & abi::hal_regs::kTamperSourceMask);
    window_[index.value()] = tamper_latched_;
    return {};
  }
  if (offset == csr_absolute(abi::hal_regs::kZeroizeTrigger)) {
    if (value == abi::hal_regs::kZeroizeTriggerMagic) {
      zeroize_keys();
      zeroize_requested_ = true;
      ++zeroize_strobes_;
    }
    return {};
  }
  if (offset == csr_absolute(abi::hal_regs::kWatchdogKick)) {
    return write_watchdog(value);
  }
  // Interrupt-pending register is write-one-to-clear (schema policy).
  if (offset == csr_absolute(abi::hal_regs::kCsrIrq)) {
    window_[index.value()] = window_[index.value()] & ~value;
    return {};
  }
  if (offset == csr_absolute(abi::hal_regs::kFaultInjectDiag)) {
    return write_fault_inject(value, offset);
  }
  // Doorbells: the host owns the H2D head and the D2H tail.
  if (offset == csr_absolute(abi::hal_regs::kH2dHeadDoorbell)) {
    publish(kH2dHead, value);
    window_[index.value()] = value;
    return {};
  }
  if ((offset == csr_absolute(abi::hal_regs::kH2dTailDoorbell)) ||
      (offset == mailbox_absolute(abi::hal_regs::kD2hHeadDoorbell))) {
    latch(SimFault::kPolicy);
    return Error::kPolicyDenied;
  }
  if (offset == mailbox_absolute(abi::hal_regs::kD2hTailDoorbell)) {
    publish(kD2hTail, value);
    window_[index.value()] = value;
    return {};
  }
  // OTP/eFuse: bits may only be set.
  if (offset >= otp_absolute() &&
      offset < abi::hal_regs::kOtpAbsoluteOffset + abi::hal_regs::kOtpBytes) {
    window_[index.value()] = window_[index.value()] | value;
    return {};
  }
  window_[index.value()] = value;
  return {};
}

Result<void> SimMmio::read_bytes(u32 offset, ByteSpan out) const noexcept {
  if ((offset % 4U) != 0U || (out.size() % 4U) != 0U) {
    return Error::kInvalidArgument;
  }
  for (usize index = 0U; index < out.size(); index += 4U) {
    const Result<u32> word = read32(offset + static_cast<u32>(index));
    if (word.is_err()) {
      return word.error();
    }
    const u32 value = word.value();
    out[index] = static_cast<u8>(value & 0xFFU);
    out[index + 1U] = static_cast<u8>((value >> 8U) & 0xFFU);
    out[index + 2U] = static_cast<u8>((value >> 16U) & 0xFFU);
    out[index + 3U] = static_cast<u8>((value >> 24U) & 0xFFU);
  }
  return {};
}

Result<void> SimMmio::write_bytes(u32 offset, ConstByteSpan in) noexcept {
  if ((offset % 4U) != 0U || (in.size() % 4U) != 0U) {
    return Error::kInvalidArgument;
  }
  for (usize index = 0U; index < in.size(); index += 4U) {
    const u32 value = static_cast<u32>(in[index]) |
                      (static_cast<u32>(in[index + 1U]) << 8U) |
                      (static_cast<u32>(in[index + 2U]) << 16U) |
                      (static_cast<u32>(in[index + 3U]) << 24U);
    const Result<void> written = write32(offset + static_cast<u32>(index), value);
    if (written.is_err()) {
      return written.error();
    }
  }
  return {};
}

void SimMmio::zeroize_keys() noexcept {
  for (usize slot = 0U; slot < kKeySlots; ++slot) {
    for (usize word = 0U; word < kKeyWords; ++word) {
      keys_[slot][word] = 0U;
    }
    key_committed_[slot] = false;
  }
  for (usize word = 0U; word < kKeyWords; ++word) {
    key_stage_[word] = 0U;
  }
  key_cursor_ = 0U;
}

void SimMmio::raise_tamper(u32 sources) noexcept {
  tamper_latched_ |= (sources & abi::hal_regs::kTamperSourceMask);
}

void SimMmio::tick(u32 ticks) noexcept {
  if (watchdog_expired_) {
    return;
  }
  const u32 remaining = abi::hal_regs::kWatchdogTimeoutTicks - watchdog_elapsed_;
  if (ticks >= remaining) {
    watchdog_elapsed_ = abi::hal_regs::kWatchdogTimeoutTicks;
    watchdog_expired_ = true;
  } else {
    watchdog_elapsed_ += ticks;
  }
}

Result<void> SimMmio::write_watchdog(u32 value) noexcept {
  if (watchdog_expired_) {
    ++watchdog_violations_;
    return Error::kTimeout;
  }
  const u32 expected = (watchdog_expected_ == 0U)
                           ? abi::hal_regs::kWatchdogKickSeq0
                           : abi::hal_regs::kWatchdogKickSeq1;
  if (value != expected) {
    ++watchdog_violations_;
    return Error::kInvalidArgument;
  }
  if (watchdog_elapsed_ < abi::hal_regs::kWatchdogMinTicks) {
    // Closed window: reject without reloading.
    ++watchdog_violations_;
    return Error::kInvalidState;
  }
  watchdog_elapsed_ = 0U;
  ++watchdog_kicks_;
  watchdog_expected_ ^= 1U;
  return {};
}

Result<void> SimMmio::write_fault_inject(u32 value, u32 offset) noexcept {
  if (production_locked_) {
    // Never a production facility, even when the build is a development one
    // with the production fuse emulated as blown.
    latch(SimFault::kPolicy);
    return Error::kPolicyDenied;
  }
  if (!fault_inject_armed_) {
    if (value != abi::hal_regs::kFaultInjectUnlockMagic) {
      latch(SimFault::kPolicy);
      return Error::kPolicyDenied;
    }
    fault_inject_armed_ = true;
    return {};
  }
  (void)offset;
  fault_inject_latch_ |= value;
  if ((value & abi::hal_regs::kFaultInjectTamper) != 0U) {
    raise_tamper(abi::hal_regs::kTamperSoftware);
  }
  if ((value & abi::hal_regs::kFaultInjectZeroize) != 0U) {
    zeroize_keys();
    zeroize_requested_ = true;
    ++zeroize_strobes_;
  }
  return {};
}

void SimMmio::publish(usize index, u32 value) noexcept {
  doorbells_[index].value = value;
  ++doorbells_[index].generation;
}

bool SimMmio::take(usize index, u32& out) noexcept {
  Doorbell& doorbell = doorbells_[index];
  if (doorbell.consumed == doorbell.generation) {
    return false;
  }
  out = doorbell.value;
  doorbell.consumed = doorbell.generation;
  return true;
}

Result<void> SimMmio::device_write_h2d_tail(u32 value) noexcept {
  publish(kH2dTail, value);
  return {};
}

Result<void> SimMmio::device_write_d2h_head(u32 value) noexcept {
  publish(kD2hHead, value);
  return {};
}

bool SimMmio::device_take_h2d_head(u32& out) noexcept {
  return take(kH2dHead, out);
}

bool SimMmio::host_take_h2d_tail(u32& out) noexcept {
  return take(kH2dTail, out);
}

bool SimMmio::host_take_d2h_head(u32& out) noexcept {
  return take(kD2hHead, out);
}

bool SimMmio::device_take_d2h_tail(u32& out) noexcept {
  return take(kD2hTail, out);
}

}  // namespace bsp
}  // namespace pqfw
