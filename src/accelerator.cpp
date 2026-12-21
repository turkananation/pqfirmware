#include "pqfirmware/accelerator.hpp"

namespace pqfirmware {

namespace {

[[nodiscard]] bool known_opcode(std::uint16_t value) noexcept {
  switch (static_cast<Opcode>(value)) {
    case Opcode::kNttMlKem:
    case Opcode::kInttMlKem:
    case Opcode::kNttMlDsa:
    case Opcode::kInttMlDsa:
    case Opcode::kSha3_256:
    case Opcode::kShake128:
    case Opcode::kShake256:
      return true;
  }
  return false;
}

}  // namespace

Status SimulatedAccelerator::validate(const Descriptor& descriptor) const noexcept {
  if (descriptor.reserved != 0U) {
    return Status::kInvalidArgument;
  }
  if (descriptor.sequence != next_sequence_) {
    return Status::kInvalidState;
  }
  if (!known_opcode(descriptor.opcode)) {
    return Status::kUnsupported;
  }
  if ((descriptor.flags & static_cast<std::uint16_t>(~kFlagIrq)) != 0U) {
    return Status::kInvalidArgument;
  }
  if (descriptor.input_len > kSharedIoBytes || descriptor.output_len > kSharedIoBytes) {
    return Status::kLengthMismatch;
  }
  if ((descriptor.input_len % 4U) != 0U || (descriptor.output_len % 4U) != 0U) {
    return Status::kLengthMismatch;
  }
  if ((descriptor.input_addr % 4U) != 0U || (descriptor.output_addr % 4U) != 0U) {
    return Status::kInvalidArgument;
  }
  if (descriptor.input_addr > kSharedIoBytes - descriptor.input_len) {
    return Status::kOutOfRange;
  }
  if (descriptor.output_addr > kSharedIoBytes - descriptor.output_len) {
    return Status::kOutOfRange;
  }
  if (descriptor.key_handle > static_cast<std::uint32_t>(SimulatedHal::kKeySlots)) {
    return Status::kInvalidArgument;
  }
  return Status::kOk;
}

Status SimulatedAccelerator::submit(const Descriptor& descriptor) noexcept {
  if (hal_.fault() != 0U) {
    return Status::kInvalidState;
  }
  const Status validity = validate(descriptor);
  if (!is_ok(validity)) {
    return validity;
  }
  if (next_sequence_ == UINT32_MAX) {
    return Status::kOverflow;
  }
  if (!pending_.push(descriptor)) {
    return Status::kOutOfRange;
  }
  ++next_sequence_;
  return Status::kOk;
}

Status SimulatedAccelerator::execute(const Descriptor& descriptor,
                                     Completion& completion) noexcept {
  std::uint32_t salt = 0U;
  std::uint32_t amount = 0U;
  switch (static_cast<Opcode>(descriptor.opcode)) {
    case Opcode::kNttMlKem:
      salt = 0x9E3779B9U;
      amount = 5U;
      break;
    case Opcode::kInttMlKem:
      salt = 0x85EBCA6BU;
      amount = 13U;
      break;
    case Opcode::kNttMlDsa:
      salt = 0xC2B2AE35U;
      amount = 7U;
      break;
    case Opcode::kInttMlDsa:
      salt = 0x27D4EB2FU;
      amount = 11U;
      break;
    case Opcode::kSha3_256:
      salt = 0x165667B1U;
      amount = 17U;
      break;
    case Opcode::kShake128:
      salt = 0xD3A2646CU;
      amount = 19U;
      break;
    case Opcode::kShake256:
      salt = 0xFD7046C5U;
      amount = 23U;
      break;
  }

  const std::uint32_t input_words = descriptor.input_len / 4U;
  const std::uint32_t output_words = descriptor.output_len / 4U;
  const std::uint32_t count = input_words < output_words ? input_words : output_words;
  for (std::uint32_t word = 0U; word < count; ++word) {
    const std::size_t input_offset =
        static_cast<std::size_t>(descriptor.input_addr / 4U) + static_cast<std::size_t>(word);
    const std::size_t output_offset =
        static_cast<std::size_t>(descriptor.output_addr / 4U) + static_cast<std::size_t>(word);
    std::uint32_t value = 0U;
    if (!is_ok(hal_.read_shared_io(input_offset, value))) {
      return Status::kInternal;
    }
    if (!is_ok(hal_.write_shared_io(output_offset, rotate_left(value ^ salt, amount)))) {
      return Status::kInternal;
    }
  }
  completion.sequence = descriptor.sequence;
  completion.status = 0;
  completion.output_len = descriptor.output_len;
  completion.reserved = 0U;
  return Status::kOk;
}

std::uint32_t SimulatedAccelerator::rotate_left(std::uint32_t value,
                                                std::uint32_t amount) noexcept {
  const std::uint32_t shift = amount % 32U;
  if (shift == 0U) {
    return value;
  }
  return (value << shift) | (value >> (32U - shift));
}

Status SimulatedAccelerator::step() noexcept {
  if (completed_.full()) {
    return Status::kInvalidState;
  }
  Descriptor descriptor{};
  if (!pending_.pop(descriptor)) {
    return Status::kInvalidState;
  }
  Completion completion{};
  const Status status = execute(descriptor, completion);
  if (!is_ok(status)) {
    completion.status = static_cast<std::int32_t>(status);
    completion.output_len = 0U;
    hal_.latch_fault(static_cast<std::uint32_t>(-static_cast<std::int32_t>(status)));
  }
  if (!completed_.push(completion)) {
    return Status::kInternal;
  }
  return status;
}

bool SimulatedAccelerator::pop_completion(Completion& out) noexcept {
  return completed_.pop(out);
}

std::size_t SimulatedAccelerator::pending() const noexcept { return pending_.size(); }

std::size_t SimulatedAccelerator::completed() const noexcept { return completed_.size(); }

std::uint32_t SimulatedAccelerator::next_sequence() const noexcept { return next_sequence_; }

}  // namespace pqfirmware
