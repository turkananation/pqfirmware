#include "pqfirmware/descriptor.hpp"

namespace pqfirmware {

namespace {

constexpr std::uint32_t kOpcodeMask = 0xFFFFU;

}  // namespace

bool is_known_opcode(std::uint16_t opcode) noexcept {
  switch (static_cast<Opcode>(opcode)) {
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

DescriptorWords encode_descriptor(const Descriptor& descriptor) noexcept {
  return DescriptorWords{
      descriptor.sequence,
      static_cast<std::uint32_t>(descriptor.opcode) |
          (static_cast<std::uint32_t>(descriptor.flags) << 16U),
      descriptor.input_len,
      descriptor.output_len,
      descriptor.input_addr,
      descriptor.output_addr,
      descriptor.key_handle,
      descriptor.reserved,
  };
}

Descriptor decode_descriptor(const DescriptorWords& words) noexcept {
  Descriptor descriptor{};
  descriptor.sequence = words[0];
  descriptor.opcode = static_cast<std::uint16_t>(words[1] & kOpcodeMask);
  descriptor.flags = static_cast<std::uint16_t>(words[1] >> 16U);
  descriptor.input_len = words[2];
  descriptor.output_len = words[3];
  descriptor.input_addr = words[4];
  descriptor.output_addr = words[5];
  descriptor.key_handle = words[6];
  descriptor.reserved = words[7];
  return descriptor;
}

CompletionWords encode_completion(const Completion& completion) noexcept {
  return CompletionWords{
      completion.sequence,
      static_cast<std::uint32_t>(completion.status),
      completion.output_len,
      completion.reserved,
  };
}

Completion decode_completion(const CompletionWords& words) noexcept {
  Completion completion{};
  completion.sequence = words[0];
  completion.status = static_cast<std::int32_t>(words[1]);
  completion.output_len = words[2];
  completion.reserved = words[3];
  return completion;
}

Status validate_descriptor(const Descriptor& descriptor) noexcept {
  if (!is_known_opcode(descriptor.opcode)) {
    return Status::kUnsupported;
  }
  if ((descriptor.flags & static_cast<std::uint16_t>(~kFlagKnownMask)) != 0U) {
    return Status::kInvalidArgument;
  }
  if (descriptor.input_len > hal_regs::kSharedIoBytes ||
      descriptor.output_len > hal_regs::kSharedIoBytes) {
    return Status::kOutOfRange;
  }
  if ((descriptor.input_addr % 4U) != 0U || (descriptor.output_addr % 4U) != 0U) {
    return Status::kInvalidArgument;
  }
  if (descriptor.input_addr > hal_regs::kSharedIoBytes - descriptor.input_len) {
    return Status::kOutOfRange;
  }
  if (descriptor.output_addr > hal_regs::kSharedIoBytes - descriptor.output_len) {
    return Status::kOutOfRange;
  }
  if (descriptor.reserved != 0U) {
    return Status::kInvalidArgument;
  }
  return Status::kOk;
}

Status validate_completion(const Completion& completion) noexcept {
  if (completion.reserved != 0U) {
    return Status::kInvalidArgument;
  }
  if (completion.status == 0) {
    if (completion.output_len > hal_regs::kSharedIoBytes) {
      return Status::kOutOfRange;
    }
  } else if (completion.output_len != 0U) {
    return Status::kInvalidArgument;
  }
  return Status::kOk;
}

}  // namespace pqfirmware
