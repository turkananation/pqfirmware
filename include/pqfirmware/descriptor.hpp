#ifndef PQFirmware_DESCRIPTOR_HPP
#define PQFirmware_DESCRIPTOR_HPP

#include <array>
#include <cstddef>
#include <cstdint>

#include "pqfirmware/status.hpp"
#include "pqfirmware/vendor/pqforge_hal_regs.hpp"

namespace pqfirmware {

namespace hal_regs = pqforge::regs;

// Accelerator opcodes, identical to the pqforge_hal ABI 1 numbering.
enum class Opcode : std::uint16_t {
  kNttMlKem = 1,
  kInttMlKem = 2,
  kNttMlDsa = 3,
  kInttMlDsa = 4,
  // NOLINTNEXTLINE(readability-identifier-naming): mirrors the pqforge_hal ABI name.
  kSha3_256 = 16,
  kShake128 = 17,
  kShake256 = 18,
};

// Descriptor flags (high half of word 1).
inline constexpr std::uint16_t kFlagLast = 1U << 0U;
inline constexpr std::uint16_t kFlagIrq = 1U << 1U;
inline constexpr std::uint16_t kFlagKnownMask = kFlagLast | kFlagIrq;

// One host-to-device descriptor, 32 bytes, eight 32-bit words.
//
// This is the pqforge_hal ABI 1 slot layout: sequence, opcode/flags,
// input_len, output_len, input_addr, output_addr, key_handle, reserved.
// ABI 1 has no CRC word; the trailing CRC-32C protection lives beside the
// slot in the ring (see ring.hpp), because word 7 is reserved and must be 0.
struct Descriptor {
  std::uint32_t sequence = 0U;
  std::uint16_t opcode = 0U;
  std::uint16_t flags = 0U;
  std::uint32_t input_len = 0U;
  std::uint32_t output_len = 0U;
  std::uint32_t input_addr = 0U;
  std::uint32_t output_addr = 0U;
  std::uint32_t key_handle = 0U;
  std::uint32_t reserved = 0U;
};

static_assert(sizeof(Descriptor) == hal_regs::kDescriptorSlotBytes,
              "descriptor must match the generated ABI slot size");
static_assert(alignof(Descriptor) == alignof(std::uint32_t),
              "descriptor must be word aligned for MMIO and ring access");
static_assert(sizeof(Descriptor) == sizeof(hal_regs::DescriptorSlot),
              "descriptor must match the generated DescriptorSlot");
static_assert(offsetof(Descriptor, sequence) == offsetof(hal_regs::DescriptorSlot, sequence),
              "descriptor sequence offset");
static_assert(offsetof(Descriptor, opcode) == offsetof(hal_regs::DescriptorSlot, opcode_flags),
              "descriptor opcode offset");
static_assert(offsetof(Descriptor, flags) ==
                  offsetof(hal_regs::DescriptorSlot, opcode_flags) + sizeof(std::uint16_t),
              "descriptor flags offset");
static_assert(offsetof(Descriptor, input_len) == offsetof(hal_regs::DescriptorSlot, input_len),
              "descriptor input_len offset");
static_assert(offsetof(Descriptor, output_len) == offsetof(hal_regs::DescriptorSlot, output_len),
              "descriptor output_len offset");
static_assert(offsetof(Descriptor, input_addr) == offsetof(hal_regs::DescriptorSlot, input_addr),
              "descriptor input_addr offset");
static_assert(offsetof(Descriptor, output_addr) == offsetof(hal_regs::DescriptorSlot, output_addr),
              "descriptor output_addr offset");
static_assert(offsetof(Descriptor, key_handle) == offsetof(hal_regs::DescriptorSlot, key_handle),
              "descriptor key_handle offset");
static_assert(offsetof(Descriptor, reserved) == offsetof(hal_regs::DescriptorSlot, reserved),
              "descriptor reserved offset");

// One device-to-host completion, 16 bytes, four 32-bit words.
struct Completion {
  std::uint32_t sequence = 0U;
  std::int32_t status = 0;
  std::uint32_t output_len = 0U;
  std::uint32_t reserved = 0U;
};

static_assert(sizeof(Completion) == hal_regs::kCompletionSlotBytes,
              "completion must match the generated ABI slot size");
static_assert(alignof(Completion) == alignof(std::uint32_t),
              "completion must be word aligned for MMIO and ring access");
static_assert(sizeof(Completion) == sizeof(hal_regs::CompletionSlot),
              "completion must match the generated CompletionSlot");
static_assert(offsetof(Completion, sequence) == offsetof(hal_regs::CompletionSlot, sequence),
              "completion sequence offset");
static_assert(offsetof(Completion, status) == offsetof(hal_regs::CompletionSlot, status),
              "completion status offset");
static_assert(offsetof(Completion, output_len) == offsetof(hal_regs::CompletionSlot, output_len),
              "completion output_len offset");
static_assert(offsetof(Completion, reserved) == offsetof(hal_regs::CompletionSlot, reserved),
              "completion reserved offset");

using DescriptorWords = std::array<std::uint32_t, hal_regs::kDescriptorSlotWords>;
using CompletionWords = std::array<std::uint32_t, hal_regs::kCompletionSlotWords>;

[[nodiscard]] DescriptorWords encode_descriptor(const Descriptor& descriptor) noexcept;
[[nodiscard]] Descriptor decode_descriptor(const DescriptorWords& words) noexcept;

[[nodiscard]] CompletionWords encode_completion(const Completion& completion) noexcept;
[[nodiscard]] Completion decode_completion(const CompletionWords& words) noexcept;

[[nodiscard]] bool is_known_opcode(std::uint16_t opcode) noexcept;

// Validates every field against the pqforge_hal ABI 1 descriptor rules plus
// the firmware's key-handle policy. Returns the first violation.
[[nodiscard]] Status validate_descriptor(const Descriptor& descriptor) noexcept;

// Validates a decoded completion: reserved must be zero, a successful status
// must carry a bounded output length, and a failed status must carry zero.
[[nodiscard]] Status validate_completion(const Completion& completion) noexcept;

}  // namespace pqfirmware

#endif  // PQFirmware_DESCRIPTOR_HPP
