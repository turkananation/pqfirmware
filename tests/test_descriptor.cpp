#include <cstddef>
#include <cstdint>

#include "pqfirmware/crc32c.hpp"
#include "pqfirmware/descriptor.hpp"
#include "test_support.hpp"

namespace {

using pqfirmware::Completion;
using pqfirmware::CompletionWords;
using pqfirmware::Descriptor;
using pqfirmware::DescriptorWords;
using pqfirmware::Opcode;
using pqfirmware::Status;
using pqfirmware::decode_completion;
using pqfirmware::decode_descriptor;
using pqfirmware::encode_completion;
using pqfirmware::encode_descriptor;
namespace hal_regs = pqfirmware::hal_regs;
using pqfirmware::is_ok;
using pqfirmware::kCrc32cCheck;
using pqfirmware::kFlagIrq;
using pqfirmware::kFlagLast;
using pqfirmware::validate_completion;
using pqfirmware::validate_descriptor;

Descriptor valid_descriptor() {
  Descriptor descriptor{};
  descriptor.sequence = 1U;
  descriptor.opcode = static_cast<std::uint16_t>(Opcode::kSha3_256);
  descriptor.flags = kFlagLast;
  descriptor.input_len = 8U;
  descriptor.output_len = 8U;
  descriptor.input_addr = 0U;
  descriptor.output_addr = 8U;
  return descriptor;
}

}  // namespace

void test_descriptor_layout() {
  CHECK(sizeof(Descriptor) == 32U);
  CHECK(sizeof(Completion) == 16U);
  CHECK(sizeof(Descriptor) == sizeof(hal_regs::DescriptorSlot));
  CHECK(sizeof(Completion) == sizeof(hal_regs::CompletionSlot));
  CHECK(offsetof(Descriptor, sequence) == 0U);
  CHECK(offsetof(Descriptor, opcode) == 4U);
  CHECK(offsetof(Descriptor, flags) == 6U);
  CHECK(offsetof(Descriptor, reserved) == 28U);
  CHECK(offsetof(Completion, sequence) == 0U);
  CHECK(offsetof(Completion, status) == 4U);
  CHECK(offsetof(Completion, output_len) == 8U);
  CHECK(offsetof(Completion, reserved) == 12U);

  // Reconciled ring geometry: real ABI entry sizes, not assumed ones.
  CHECK(hal_regs::kDescriptorSlotBytes == 32U);
  CHECK(hal_regs::kCompletionSlotBytes == 16U);
  CHECK(hal_regs::kH2dRingEntries == 64U);
  CHECK(hal_regs::kD2hRingEntries == 64U);
  CHECK(hal_regs::kH2dRingEntries * sizeof(Descriptor) == hal_regs::kH2dRingBytes);
  CHECK(hal_regs::kD2hRingEntries * sizeof(Completion) == hal_regs::kD2hRingBytes);
  CHECK(hal_regs::kH2dRingBytes == 0x800U);
  CHECK(hal_regs::kD2hRingBytes == 0x400U);

  // Native HAL status values are never renumbered.
  CHECK(static_cast<std::int32_t>(Status::kOk) == 0);
  CHECK(static_cast<std::int32_t>(Status::kInvalidArgument) == -1);
  CHECK(static_cast<std::int32_t>(Status::kInvalidState) == -2);
  CHECK(static_cast<std::int32_t>(Status::kLengthMismatch) == -4);
  CHECK(static_cast<std::int32_t>(Status::kOutOfRange) == -5);
  CHECK(static_cast<std::int32_t>(Status::kOverflow) == -6);
  CHECK(static_cast<std::int32_t>(Status::kUnsupported) == -16);
  CHECK(static_cast<std::int32_t>(Status::kInternal) == -18);
}

void test_descriptor_word_codec() {
  Descriptor descriptor = valid_descriptor();
  descriptor.sequence = 0x01020304U;
  descriptor.opcode = static_cast<std::uint16_t>(Opcode::kShake256);
  descriptor.flags = static_cast<std::uint16_t>(kFlagLast | kFlagIrq);
  descriptor.input_len = 64U;
  descriptor.output_len = 128U;
  descriptor.input_addr = 256U;
  descriptor.output_addr = 1024U;
  descriptor.key_handle = 3U;

  const DescriptorWords words = encode_descriptor(descriptor);
  CHECK(words[0] == descriptor.sequence);
  CHECK(words[1] == (static_cast<std::uint32_t>(Opcode::kShake256) |
                     (static_cast<std::uint32_t>(kFlagLast | kFlagIrq) << 16U)));
  CHECK(words[7] == 0U);

  const Descriptor decoded = decode_descriptor(words);
  CHECK(decoded.sequence == descriptor.sequence);
  CHECK(decoded.opcode == descriptor.opcode);
  CHECK(decoded.flags == descriptor.flags);
  CHECK(decoded.input_len == descriptor.input_len);
  CHECK(decoded.output_len == descriptor.output_len);
  CHECK(decoded.input_addr == descriptor.input_addr);
  CHECK(decoded.output_addr == descriptor.output_addr);
  CHECK(decoded.key_handle == descriptor.key_handle);
  CHECK(decoded.reserved == 0U);

  Completion completion{};
  completion.sequence = 7U;
  completion.status = static_cast<std::int32_t>(Status::kOutOfRange);
  completion.output_len = 0U;
  const CompletionWords completion_words = encode_completion(completion);
  const Completion decoded_completion = decode_completion(completion_words);
  CHECK(decoded_completion.sequence == completion.sequence);
  CHECK(decoded_completion.status == completion.status);
  CHECK(decoded_completion.output_len == completion.output_len);
  CHECK(decoded_completion.reserved == 0U);
}

void test_descriptor_validation() {
  Descriptor descriptor = valid_descriptor();
  CHECK(is_ok(validate_descriptor(descriptor)));

  descriptor.reserved = 1U;
  CHECK(validate_descriptor(descriptor) == Status::kInvalidArgument);
  descriptor = valid_descriptor();

  descriptor.opcode = 99U;
  CHECK(validate_descriptor(descriptor) == Status::kUnsupported);
  descriptor = valid_descriptor();

  descriptor.flags = static_cast<std::uint16_t>(0x8000U);
  CHECK(validate_descriptor(descriptor) == Status::kInvalidArgument);
  descriptor = valid_descriptor();

  descriptor.input_len = hal_regs::kSharedIoBytes + 4U;
  CHECK(validate_descriptor(descriptor) == Status::kOutOfRange);
  descriptor = valid_descriptor();
  descriptor.output_len = hal_regs::kSharedIoBytes + 4U;
  CHECK(validate_descriptor(descriptor) == Status::kOutOfRange);
  descriptor = valid_descriptor();

  descriptor.input_addr = 2U;
  CHECK(validate_descriptor(descriptor) == Status::kInvalidArgument);
  descriptor = valid_descriptor();

  descriptor.input_addr = hal_regs::kSharedIoBytes - 4U;
  descriptor.input_len = 8U;
  CHECK(validate_descriptor(descriptor) == Status::kOutOfRange);
  descriptor = valid_descriptor();

  descriptor.output_addr = hal_regs::kSharedIoBytes;
  descriptor.output_len = 4U;
  CHECK(validate_descriptor(descriptor) == Status::kOutOfRange);
  descriptor = valid_descriptor();

  descriptor.input_len = 0U;
  descriptor.input_addr = hal_regs::kSharedIoBytes;
  CHECK(is_ok(validate_descriptor(descriptor)));
}

void test_completion_contract() {
  Completion completion{};
  completion.sequence = 9U;
  completion.status = 0;
  completion.output_len = 32U;
  CHECK(is_ok(validate_completion(completion)));

  completion.reserved = 1U;
  CHECK(validate_completion(completion) == Status::kInvalidArgument);

  completion.reserved = 0U;
  completion.output_len = hal_regs::kSharedIoBytes + 4U;
  CHECK(validate_completion(completion) == Status::kOutOfRange);

  completion.status = static_cast<std::int32_t>(Status::kInvalidArgument);
  completion.output_len = 4U;
  CHECK(validate_completion(completion) == Status::kInvalidArgument);

  completion.output_len = 0U;
  CHECK(is_ok(validate_completion(completion)));
}

void test_crc32c_vectors() {
  const std::uint8_t check_bytes[] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  CHECK(pqfirmware::crc32c(check_bytes, sizeof(check_bytes)) == kCrc32cCheck);
  const std::uint8_t empty[] = {0U};
  CHECK(pqfirmware::crc32c(empty, 0U) == 0U);

  const DescriptorWords words = encode_descriptor(valid_descriptor());
  const std::uint32_t baseline = pqfirmware::crc32c_words(words.data(), words.size());
  DescriptorWords changed = words;
  changed[2] ^= 0x1U;
  CHECK(pqfirmware::crc32c_words(changed.data(), changed.size()) != baseline);
}
