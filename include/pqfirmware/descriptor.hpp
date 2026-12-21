#ifndef PQFirmware_DESCRIPTOR_HPP
#define PQFirmware_DESCRIPTOR_HPP

#include <cstddef>
#include <cstdint>

namespace pqfirmware {

// Accelerator opcodes, identical to the pqforge_hal ABI 1 numbering.
enum class Opcode : std::uint16_t {
  kNttMlKem = 1,
  kInttMlKem = 2,
  kNttMlDsa = 3,
  kInttMlDsa = 4,
  kSha3_256 = 16,
  kShake128 = 17,
  kShake256 = 18,
};

// Descriptor flags: bit 0 requests an interrupt. The LAST flag is zero.
inline constexpr std::uint16_t kFlagIrq = 1;

// One descriptor, 32 bytes, matching the HAL word layout.
struct Descriptor {
  std::uint32_t sequence = 0;
  std::uint16_t opcode = 0;
  std::uint16_t flags = 0;
  std::uint32_t input_len = 0;
  std::uint32_t output_len = 0;
  std::uint32_t input_addr = 0;
  std::uint32_t output_addr = 0;
  std::uint32_t key_handle = 0;
  std::uint32_t reserved = 0;
};

static_assert(sizeof(Descriptor) == 32U, "descriptor must be 32 bytes");
static_assert(offsetof(Descriptor, sequence) == 0U, "descriptor sequence offset");
static_assert(offsetof(Descriptor, opcode) == 4U, "descriptor opcode offset");
static_assert(offsetof(Descriptor, flags) == 6U, "descriptor flags offset");
static_assert(offsetof(Descriptor, input_len) == 8U, "descriptor input_len offset");
static_assert(offsetof(Descriptor, output_len) == 12U, "descriptor output_len offset");
static_assert(offsetof(Descriptor, input_addr) == 16U, "descriptor input_addr offset");
static_assert(offsetof(Descriptor, output_addr) == 20U, "descriptor output_addr offset");
static_assert(offsetof(Descriptor, key_handle) == 24U, "descriptor key_handle offset");
static_assert(offsetof(Descriptor, reserved) == 28U, "descriptor reserved offset");

// One completion, 16 bytes, matching the HAL word layout.
struct Completion {
  std::uint32_t sequence = 0;
  std::int32_t status = 0;
  std::uint32_t output_len = 0;
  std::uint32_t reserved = 0;
};

static_assert(sizeof(Completion) == 16U, "completion must be 16 bytes");
static_assert(offsetof(Completion, sequence) == 0U, "completion sequence offset");
static_assert(offsetof(Completion, status) == 4U, "completion status offset");
static_assert(offsetof(Completion, output_len) == 8U, "completion output_len offset");
static_assert(offsetof(Completion, reserved) == 12U, "completion reserved offset");

}  // namespace pqfirmware

#endif  // PQFirmware_DESCRIPTOR_HPP
