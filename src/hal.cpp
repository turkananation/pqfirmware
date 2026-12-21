#include "pqfirmware/hal.hpp"

namespace pqfirmware {

Status SimulatedHal::register_index(Register reg, std::size_t& index) noexcept {
  const std::uint32_t offset = static_cast<std::uint32_t>(reg);
  if ((offset % 4U) != 0U) {
    return Status::kInvalidArgument;
  }
  const std::size_t word = static_cast<std::size_t>(offset) / 4U;
  if (word >= kRegisterWindowWords) {
    return Status::kOutOfRange;
  }
  index = word;
  return Status::kOk;
}

Status SimulatedHal::read_register(Register reg, std::uint32_t& out) const noexcept {
  if (reg == Register::kFault) {
    out = fault_;
    return Status::kOk;
  }
  std::size_t index = 0U;
  const Status status = register_index(reg, index);
  if (!is_ok(status)) {
    return status;
  }
  out = registers_[index];
  return Status::kOk;
}

Status SimulatedHal::write_register(Register reg, std::uint32_t value) noexcept {
  if (reg == Register::kFault) {
    return Status::kInvalidState;
  }
  // Zeroization must stay possible while a fault is latched.
  if (reg == Register::kKeyVaultZeroize) {
    if (value != 1U) {
      return Status::kInvalidArgument;
    }
    return request_key_vault_zeroize();
  }
  if (fault_ != 0U) {
    return Status::kInvalidState;
  }
  std::size_t index = 0U;
  const Status status = register_index(reg, index);
  if (!is_ok(status)) {
    return status;
  }
  registers_[index] = value;
  return Status::kOk;
}

Status SimulatedHal::write_shared_io(std::size_t offset_words,
                                     std::uint32_t value) noexcept {
  if (offset_words >= kSharedIoWords) {
    return Status::kOutOfRange;
  }
  shared_io_[offset_words] = value;
  return Status::kOk;
}

Status SimulatedHal::read_shared_io(std::size_t offset_words,
                                    std::uint32_t& out) const noexcept {
  if (offset_words >= kSharedIoWords) {
    return Status::kOutOfRange;
  }
  out = shared_io_[offset_words];
  return Status::kOk;
}

Status SimulatedHal::load_key(std::size_t slot,
                              const std::array<std::uint32_t, kKeyWords>& key) noexcept {
  if (slot >= kKeySlots) {
    return Status::kOutOfRange;
  }
  for (std::size_t word = 0U; word < kKeyWords; ++word) {
    keys_[slot][word] = key[word];
  }
  return Status::kOk;
}

Status SimulatedHal::request_key_vault_zeroize() noexcept {
  for (std::size_t slot = 0U; slot < kKeySlots; ++slot) {
    for (std::size_t word = 0U; word < kKeyWords; ++word) {
      keys_[slot][word] = 0U;
    }
  }
  zeroize_requested_ = true;
  return Status::kOk;
}

bool SimulatedHal::key_vault_zeroize_requested() const noexcept { return zeroize_requested_; }

void SimulatedHal::latch_fault(std::uint32_t fault) noexcept { fault_ |= fault; }

std::uint32_t SimulatedHal::fault() const noexcept { return fault_; }

Status SimulatedHal::clear_fault() noexcept {
  if (!zeroize_requested_) {
    return Status::kInvalidState;
  }
  fault_ = 0U;
  return Status::kOk;
}

std::uint32_t SimulatedHal::register_word(Register reg) const noexcept {
  std::uint32_t value = 0U;
  if (!is_ok(read_register(reg, value))) {
    return 0U;
  }
  return value;
}

}  // namespace pqfirmware
