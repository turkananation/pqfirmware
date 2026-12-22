#include "pqfirmware/accelerator.hpp"

namespace pqfirmware {

namespace {

[[nodiscard]] std::uint32_t rotate_left(std::uint32_t value,
                                        std::uint32_t amount) noexcept {
  const std::uint32_t shift = amount % 32U;
  if (shift == 0U) {
    return value;
  }
  return (value << shift) | (value >> (32U - shift));
}

}  // namespace

std::uint32_t KernelEngine::transform(Opcode opcode, std::uint32_t value) noexcept {
  std::uint32_t salt = 0U;
  std::uint32_t amount = 0U;
  switch (opcode) {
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
  return rotate_left(value ^ salt, amount);
}

Status KernelEngine::execute(const Descriptor& descriptor,
                             Completion& completion) noexcept {
  if (!is_known_opcode(descriptor.opcode)) {
    return Status::kUnsupported;
  }
  if ((descriptor.input_len % 4U) != 0U || (descriptor.output_len % 4U) != 0U) {
    return Status::kLengthMismatch;
  }
  // Check the lengths before subtracting, so the range test cannot underflow
  // even if a caller skipped descriptor validation.
  if (descriptor.input_len > hal_regs::kSharedIoBytes ||
      descriptor.output_len > hal_regs::kSharedIoBytes) {
    return Status::kOutOfRange;
  }
  if (descriptor.input_addr > hal_regs::kSharedIoBytes - descriptor.input_len ||
      descriptor.output_addr > hal_regs::kSharedIoBytes - descriptor.output_len) {
    return Status::kOutOfRange;
  }

  const Opcode opcode = static_cast<Opcode>(descriptor.opcode);
  const std::uint32_t input_words = descriptor.input_len / 4U;
  const std::uint32_t output_words = descriptor.output_len / 4U;
  const std::uint32_t count = input_words < output_words ? input_words : output_words;
  for (std::uint32_t word = 0U; word < count; ++word) {
    const std::uint32_t input_offset = descriptor.input_addr + (word * 4U);
    const std::uint32_t output_offset = descriptor.output_addr + (word * 4U);
    std::uint32_t value = 0U;
    Status status = hal_.read_shared_io(input_offset, value);
    if (!is_ok(status)) {
      return Status::kInternal;
    }
    status = hal_.write_shared_io(output_offset, transform(opcode, value));
    if (!is_ok(status)) {
      return Status::kInternal;
    }
  }

  completion.sequence = descriptor.sequence;
  completion.status = 0;
  completion.output_len = descriptor.output_len;
  completion.reserved = 0U;
  return Status::kOk;
}

SimulatedAccelerator::SimulatedAccelerator(SimulatedHal& hal) noexcept
    : hal_(hal),
      engine_(hal),
      pending_(pending_storage_.data()),
      completed_(completed_storage_.data()) {
  for (auto& word : pending_storage_) {
    word.store(0U, std::memory_order_relaxed);
  }
  for (auto& word : completed_storage_) {
    word.store(0U, std::memory_order_relaxed);
  }
}

Status SimulatedAccelerator::submit(const Descriptor& descriptor) noexcept {
  if (hal_.fault() != 0U) {
    return Status::kInvalidState;
  }
  if (descriptor.sequence != next_sequence_) {
    return Status::kInvalidState;
  }
  const Status validity = validate_descriptor(descriptor);
  if (!is_ok(validity)) {
    return validity;
  }
  if (descriptor.key_handle > SimulatedHal::kKeySlots) {
    return Status::kInvalidArgument;
  }
  if (next_sequence_ == UINT32_MAX) {
    return Status::kOverflow;
  }
  if (pending_.push(descriptor) != RingResult::kOk) {
    return Status::kOutOfRange;
  }
  ++next_sequence_;
  return Status::kOk;
}

Status SimulatedAccelerator::step() noexcept {
  if (completed_.full()) {
    return Status::kInvalidState;
  }
  Descriptor descriptor{};
  if (pending_.pop(descriptor) != RingResult::kOk) {
    return Status::kInvalidState;
  }
  Completion completion{};
  const Status status = engine_.execute(descriptor, completion);
  if (!is_ok(status)) {
    completion.sequence = descriptor.sequence;
    completion.status = static_cast<std::int32_t>(status);
    completion.output_len = 0U;
    completion.reserved = 0U;
    hal_.latch_fault(FaultCode::kEngine);
  }
  if (completed_.push(completion) != RingResult::kOk) {
    hal_.latch_fault(FaultCode::kCompletionRing);
    return Status::kInternal;
  }
  return status;
}

bool SimulatedAccelerator::pop_completion(Completion& out) noexcept {
  return completed_.pop(out) == RingResult::kOk;
}

std::size_t SimulatedAccelerator::pending() const noexcept { return pending_.size(); }

std::size_t SimulatedAccelerator::completed() const noexcept { return completed_.size(); }

std::uint32_t SimulatedAccelerator::next_sequence() const noexcept { return next_sequence_; }

}  // namespace pqfirmware
