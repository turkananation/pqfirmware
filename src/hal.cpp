#include "pqfirmware/hal.hpp"

namespace pqfirmware {

namespace {

[[nodiscard]] constexpr bool in_range(std::uint32_t offset,
                                     std::uint32_t begin,
                                     std::uint32_t bytes) noexcept {
  return offset >= begin && offset < (begin + bytes);
}

}  // namespace

SimulatedHal::SimulatedHal() noexcept {
  for (auto& word : window_) {
    word.store(0U, std::memory_order_relaxed);
  }
  status_bits_ = hal_regs::kStatusReady;
  window_[csr(hal_regs::kCsrStatus) / 4U].store(hal_regs::kStatusReady,
                                               std::memory_order_relaxed);
  window_[csr(hal_regs::kCsrVersion) / 4U].store(kVersionValue,
                                                std::memory_order_relaxed);
  window_[reserved(hal_regs::kReservedMagic) / 4U].store(hal_regs::kReservedMagicValue,
                                                         std::memory_order_relaxed);
  window_[mailbox(hal_regs::kMailboxStatus) / 4U].store(hal_regs::kMailboxStatusEmpty,
                                                        std::memory_order_relaxed);
  window_[mailbox(hal_regs::kMailboxDepth) / 4U].store(1U, std::memory_order_relaxed);
  window_[shared_io(hal_regs::kSharedIoCapacity) / 4U].store(hal_regs::kSharedIoBytes,
                                                             std::memory_order_relaxed);
  window_[key_vault(hal_regs::kKeyVaultStatus) / 4U].store(hal_regs::kKeyVaultStatusReady,
                                                           std::memory_order_relaxed);
}

Status SimulatedHal::window_index(std::uint32_t offset, std::size_t& index) const noexcept {
  if ((offset % 4U) != 0U) {
    return Status::kInvalidArgument;
  }
  if (offset >= kWindowBytes) {
    return Status::kOutOfRange;
  }
  index = static_cast<std::size_t>(offset) / sizeof(std::uint32_t);
  return Status::kOk;
}

Status SimulatedHal::read32(std::uint32_t offset, std::uint32_t& out) const noexcept {
  std::size_t index = 0U;
  const Status status = window_index(offset, index);
  if (!is_ok(status)) {
    return status;
  }
  // Write-only key-vault registers never expose their contents. The index and
  // status registers are readable; data, commit, and the zeroize strobe are not.
  if (offset == key_vault(hal_regs::kKeyVaultData) ||
      offset == key_vault(hal_regs::kKeyVaultCommit) ||
      offset == key_vault(hal_regs::kKeyVaultZeroize)) {
    return Status::kInvalidArgument;
  }
  out = window_[index].load(std::memory_order_relaxed);
  return Status::kOk;
}

Status SimulatedHal::write32(std::uint32_t offset, std::uint32_t value) noexcept {
  std::size_t index = 0U;
  const Status status = window_index(offset, index);
  if (!is_ok(status)) {
    return status;
  }

  // Read-only registers.
  if (offset == csr(hal_regs::kCsrStatus) || offset == csr(hal_regs::kCsrVersion) ||
      offset == reserved(hal_regs::kReservedMagic) ||
      offset == mailbox(hal_regs::kMailboxStatus) ||
      offset == mailbox(hal_regs::kMailboxDepth) ||
      offset == shared_io(hal_regs::kSharedIoCapacity) ||
      offset == key_vault(hal_regs::kKeyVaultStatus)) {
    return Status::kInvalidArgument;
  }

  // Interrupt-pending register: write one to clear.
  if (offset == csr(hal_regs::kCsrIrq)) {
    const std::uint32_t pending =
        window_[index].load(std::memory_order_relaxed) & ~value;
    window_[index].store(pending, std::memory_order_relaxed);
    return Status::kOk;
  }

  // Control: ZEROIZE and RESET are self-clearing strobes.
  if (offset == csr(hal_regs::kCsrCtrl)) {
    if ((value & hal_regs::kCtrlZeroize) != 0U) {
      static_cast<void>(request_key_vault_zeroize());
    }
    if ((value & hal_regs::kCtrlReset) != 0U) {
      reset_registers();
    }
    const std::uint32_t stored =
        value & ~(hal_regs::kCtrlZeroize | hal_regs::kCtrlReset);
    if (fault_ != 0U && (stored & hal_regs::kCtrlStart) != 0U) {
      return Status::kInvalidState;
    }
    window_[index].store(stored, std::memory_order_relaxed);
    return Status::kOk;
  }

  // Key vault write path. Zeroization stays possible while a fault is latched;
  // loading or committing key material does not.
  if (offset == key_vault(hal_regs::kKeyVaultData)) {
    if (fault_ != 0U) {
      return Status::kInvalidState;
    }
    if (key_cursor_ >= kKeyWords) {
      return Status::kOverflow;
    }
    keys_[key_index_][key_cursor_] = value;
    ++key_cursor_;
    return Status::kOk;
  }
  if (offset == key_vault(hal_regs::kKeyVaultIndex)) {
    if (fault_ != 0U) {
      return Status::kInvalidState;
    }
    if (value >= kKeySlots) {
      return Status::kOutOfRange;
    }
    key_index_ = value;
    key_cursor_ = 0U;
    window_[index].store(value, std::memory_order_relaxed);
    return Status::kOk;
  }
  if (offset == key_vault(hal_regs::kKeyVaultCommit)) {
    if (fault_ != 0U) {
      return Status::kInvalidState;
    }
    if (value != 1U) {
      return Status::kInvalidArgument;
    }
    if (key_cursor_ != kKeyWords) {
      return Status::kInvalidState;
    }
    key_committed_ = true;
    const std::size_t status_index = key_vault(hal_regs::kKeyVaultStatus) / 4U;
    const std::uint32_t vault_status =
        window_[status_index].load(std::memory_order_relaxed);
    window_[status_index].store(vault_status | hal_regs::kKeyVaultStatusCommitted,
                                std::memory_order_relaxed);
    set_status_bits(hal_regs::kStatusKeyVaultLocked);
    return Status::kOk;
  }
  if (offset == key_vault(hal_regs::kKeyVaultZeroize)) {
    if (value != hal_regs::kKeyVaultZeroizeStrobe) {
      return Status::kInvalidArgument;
    }
    return request_key_vault_zeroize();
  }

  // OTP/eFuse is one-way and monotonically programmed: a write must be a
  // bitwise superset of the current value, so a bit can be set but never
  // cleared. Read-modify-burn is the only correct caller pattern.
  if (in_range(offset, kOtpAbsoluteOffset, hal_regs::kOtpBytes)) {
    const std::uint32_t current = window_[index].load(std::memory_order_relaxed);
    if ((value & current) != current) {
      return Status::kInvalidArgument;
    }
    window_[index].store(value, std::memory_order_relaxed);
    return Status::kOk;
  }

  window_[index].store(value, std::memory_order_relaxed);
  return Status::kOk;
}

Status SimulatedHal::read_register(Register reg, std::uint32_t& out) const noexcept {
  return read32(offset_of(reg), out);
}

Status SimulatedHal::write_register(Register reg, std::uint32_t value) noexcept {
  return write32(offset_of(reg), value);
}

std::uint32_t SimulatedHal::register_word(Register reg) const noexcept {
  std::uint32_t value = 0U;
  if (!is_ok(read_register(reg, value))) {
    return 0U;
  }
  return value;
}

Status SimulatedHal::write_shared_io(std::uint32_t byte_offset,
                                     std::uint32_t value) noexcept {
  if ((byte_offset % 4U) != 0U) {
    return Status::kInvalidArgument;
  }
  if (byte_offset >= hal_regs::kSharedIoWindowBytes) {
    return Status::kOutOfRange;
  }
  return write32(shared_io(byte_offset), value);
}

Status SimulatedHal::read_shared_io(std::uint32_t byte_offset,
                                    std::uint32_t& out) const noexcept {
  if ((byte_offset % 4U) != 0U) {
    return Status::kInvalidArgument;
  }
  if (byte_offset >= hal_regs::kSharedIoWindowBytes) {
    return Status::kOutOfRange;
  }
  return read32(shared_io(byte_offset), out);
}

std::atomic<std::uint32_t>* SimulatedHal::h2d_slot_storage() noexcept {
  return &window_[kH2dRingAbsoluteOffset / 4U];
}

std::atomic<std::uint32_t>* SimulatedHal::d2h_slot_storage() noexcept {
  return &window_[kD2hRingAbsoluteOffset / 4U];
}

Status SimulatedHal::load_key(std::size_t slot,
                              const std::array<std::uint32_t, kKeyWords>& key) noexcept {
  Status status = write_register(Register::kKeyVaultIndex, static_cast<std::uint32_t>(slot));
  if (!is_ok(status)) {
    return status;
  }
  for (std::size_t word = 0U; word < kKeyWords; ++word) {
    status = write_register(Register::kKeyVaultData, key[word]);
    if (!is_ok(status)) {
      return status;
    }
  }
  return write_register(Register::kKeyVaultCommit, 1U);
}

Status SimulatedHal::request_key_vault_zeroize() noexcept {
  for (std::size_t slot = 0U; slot < kKeySlots; ++slot) {
    for (std::size_t word = 0U; word < kKeyWords; ++word) {
      keys_[slot][word] = 0U;
    }
  }
  key_cursor_ = 0U;
  key_committed_ = false;
  zeroize_requested_ = true;
  zeroize_pending_ = true;
  clear_status_bits(hal_regs::kStatusKeyVaultLocked);
  window_[key_vault(hal_regs::kKeyVaultStatus) / 4U].store(
      hal_regs::kKeyVaultStatusZeroized, std::memory_order_relaxed);
  return Status::kOk;
}

bool SimulatedHal::key_vault_zeroize_requested() const noexcept { return zeroize_requested_; }

bool SimulatedHal::consume_zeroize_strobe() noexcept {
  const bool pending = zeroize_pending_;
  zeroize_pending_ = false;
  return pending;
}

void SimulatedHal::latch_fault(FaultCode code) noexcept {
  fault_ |= to_mask(code);
  set_status_bits(hal_regs::kStatusFault);
}

void SimulatedHal::inject_fault(FaultCode code) noexcept { latch_fault(code); }

std::uint32_t SimulatedHal::fault() const noexcept { return fault_; }

Status SimulatedHal::clear_fault() noexcept {
  if (!zeroize_requested_) {
    return Status::kInvalidState;
  }
  fault_ = 0U;
  clear_status_bits(hal_regs::kStatusFault);
  return Status::kOk;
}

void SimulatedHal::set_status_bits(std::uint32_t bits) noexcept {
  status_bits_ |= bits;
  std::size_t index = 0U;
  if (is_ok(window_index(csr(hal_regs::kCsrStatus), index))) {
    const std::uint32_t current = window_[index].load(std::memory_order_relaxed);
    window_[index].store(current | bits, std::memory_order_relaxed);
  }
}

void SimulatedHal::clear_status_bits(std::uint32_t bits) noexcept {
  status_bits_ &= ~bits;
  std::size_t index = 0U;
  if (is_ok(window_index(csr(hal_regs::kCsrStatus), index))) {
    const std::uint32_t current = window_[index].load(std::memory_order_relaxed);
    window_[index].store(current & ~bits, std::memory_order_relaxed);
  }
}

void SimulatedHal::raise_irq(std::uint32_t bits) noexcept {
  irq_pending_ |= bits;
  std::size_t index = 0U;
  if (is_ok(window_index(csr(hal_regs::kCsrIrq), index))) {
    const std::uint32_t current = window_[index].load(std::memory_order_relaxed);
    window_[index].store(current | bits, std::memory_order_relaxed);
  }
}

std::uint32_t SimulatedHal::irq_pending() const noexcept { return irq_pending_; }

void SimulatedHal::reset_registers() noexcept {
  // A reset never clears a sticky fault or a committed key lock; only the
  // transient status and interrupt state is dropped.
  std::uint32_t status = hal_regs::kStatusReady;
  if (fault_ != 0U) {
    status |= hal_regs::kStatusFault;
  }
  if (key_committed_) {
    status |= hal_regs::kStatusKeyVaultLocked;
  }
  status_bits_ = status;
  irq_pending_ = 0U;
  window_[csr(hal_regs::kCsrStatus) / 4U].store(status,
                                               std::memory_order_relaxed);
  window_[csr(hal_regs::kCsrIrq) / 4U].store(0U, std::memory_order_relaxed);
  window_[mailbox(hal_regs::kMailboxStatus) / 4U].store(hal_regs::kMailboxStatusEmpty,
                                                        std::memory_order_relaxed);
}

}  // namespace pqfirmware
