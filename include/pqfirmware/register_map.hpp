#ifndef PQFirmware_REGISTER_MAP_HPP
#define PQFirmware_REGISTER_MAP_HPP

#include <cstdint>

#include "pqfirmware/vendor/pqforge_hal_regs.hpp"

namespace pqfirmware {

namespace hal_regs = pqforge::regs;

// Absolute offsets inside the 64 KiB accelerator window. The generated header
// names registers relative to their window, so each value is the window offset
// plus the register offset. No number is duplicated from the schema.
[[nodiscard]] constexpr std::uint32_t csr(std::uint32_t relative) noexcept {
  return hal_regs::kCsrWindowOffset + relative;
}
[[nodiscard]] constexpr std::uint32_t mailbox(std::uint32_t relative) noexcept {
  return hal_regs::kMailboxWindowOffset + relative;
}
[[nodiscard]] constexpr std::uint32_t shared_io(std::uint32_t relative) noexcept {
  return hal_regs::kSharedIoWindowOffset + relative;
}
[[nodiscard]] constexpr std::uint32_t key_vault(std::uint32_t relative) noexcept {
  return hal_regs::kKeyVaultWindowOffset + relative;
}
[[nodiscard]] constexpr std::uint32_t reserved(std::uint32_t relative) noexcept {
  return hal_regs::kReservedWindowOffset + relative;
}

// Every named register in schema version 1, as an absolute window offset.
enum class Register : std::uint32_t {
  kCsrCtrl = csr(hal_regs::kCsrCtrl),
  kCsrStatus = csr(hal_regs::kCsrStatus),
  kCsrIrq = csr(hal_regs::kCsrIrq),
  kCsrIrqEnable = csr(hal_regs::kCsrIrqEnable),
  kCsrCommand = csr(hal_regs::kCsrCommand),
  kCsrError = csr(hal_regs::kCsrError),
  kCsrSequence = csr(hal_regs::kCsrSequence),
  kCsrDescriptorAddr = csr(hal_regs::kCsrDescriptorAddr),
  kCsrCompletionAddr = csr(hal_regs::kCsrCompletionAddr),
  kCsrVersion = csr(hal_regs::kCsrVersion),
  kMailboxCommand = mailbox(hal_regs::kMailboxCommand),
  kMailboxResponse = mailbox(hal_regs::kMailboxResponse),
  kMailboxStatus = mailbox(hal_regs::kMailboxStatus),
  kMailboxDepth = mailbox(hal_regs::kMailboxDepth),
  kSharedIoData = shared_io(hal_regs::kSharedIoData),
  kSharedIoLength = shared_io(hal_regs::kSharedIoLength),
  kSharedIoStatus = shared_io(hal_regs::kSharedIoStatus),
  kSharedIoCapacity = shared_io(hal_regs::kSharedIoCapacity),
  kKeyVaultData = key_vault(hal_regs::kKeyVaultData),
  kKeyVaultIndex = key_vault(hal_regs::kKeyVaultIndex),
  kKeyVaultCommit = key_vault(hal_regs::kKeyVaultCommit),
  kKeyVaultStatus = key_vault(hal_regs::kKeyVaultStatus),
  kKeyVaultZeroize = key_vault(hal_regs::kKeyVaultZeroize),
  kReservedScratch = reserved(hal_regs::kReservedScratch),
  kReservedMagic = reserved(hal_regs::kReservedMagic),
};

[[nodiscard]] constexpr std::uint32_t offset_of(Register reg) noexcept {
  return static_cast<std::uint32_t>(reg);
}

// Absolute offsets of the regions that are addressed as memory, not as
// single registers.
inline constexpr std::uint32_t kH2dRingAbsoluteOffset = csr(hal_regs::kH2dRingOffset);
inline constexpr std::uint32_t kD2hRingAbsoluteOffset = mailbox(hal_regs::kD2hRingOffset);
inline constexpr std::uint32_t kMailboxPayloadAbsoluteOffset =
    mailbox(hal_regs::kMailboxPayloadOffset);
inline constexpr std::uint32_t kOtpAbsoluteOffset = reserved(hal_regs::kOtpOffset);

// Read-only version register value: hardware ID in the upper half, ABI in the
// lower half.
inline constexpr std::uint32_t kVersionValue =
    (hal_regs::kHardwareId << 16U) | hal_regs::kAbiVersion;

}  // namespace pqfirmware

#endif  // PQFirmware_REGISTER_MAP_HPP
