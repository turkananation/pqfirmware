#ifndef PQFW_ABI_PQFORGE_HAL_REGS_HPP
#define PQFW_ABI_PQFORGE_HAL_REGS_HPP

// ABI mirror of the regenerated pqforge_hal register contract.
//
// The MMIO contract is NOT re-typed here: the vendored, generated C++ header
// (include/pqfirmware/vendor/pqforge_hal_regs.hpp, a verbatim copy kept in
// sync by scripts/sync-pqforge-hal-regs.sh) is the single definition, and this
// header exposes it under the pqfw ABI namespace together with structural
// assertions. No address is invented and none is duplicated as a literal.
//
// Layering note: abi/ may only include core/; the vendor/ generated header is
// a foreign ABI artifact, not an internal layer, and is the one allowed
// exception (see docs/ARCHITECTURE.md and scripts/check_layer_deps.py).

#include "pqfirmware/vendor/pqforge_hal_regs.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace abi {

namespace hal_regs = ::pqforge::regs;

// Accelerator window geometry (schema version 1).
inline constexpr u32 kAcceleratorBase = hal_regs::kAcceleratorBase;
inline constexpr u32 kAcceleratorWindowBytes = hal_regs::kAcceleratorWindowBytes;
inline constexpr u32 kAbiVersion = hal_regs::kAbiVersion;
inline constexpr u32 kHardwareId = hal_regs::kHardwareId;

// ABI entry sizes.
inline constexpr u32 kDescriptorSlotWords = hal_regs::kDescriptorSlotWords;
inline constexpr u32 kDescriptorSlotBytes = hal_regs::kDescriptorSlotBytes;
inline constexpr u32 kCompletionSlotWords = hal_regs::kCompletionSlotWords;
inline constexpr u32 kCompletionSlotBytes = hal_regs::kCompletionSlotBytes;

// Rings.
inline constexpr u32 kH2dRingEntries = hal_regs::kH2dRingEntries;
inline constexpr u32 kH2dRingBytes = hal_regs::kH2dRingBytes;
inline constexpr u32 kD2hRingEntries = hal_regs::kD2hRingEntries;
inline constexpr u32 kD2hRingBytes = hal_regs::kD2hRingBytes;

// Version register value: hardware ID in the upper half, ABI in the lower.
inline constexpr u32 kVersionValue =
    (hal_regs::kHardwareId << 16U) | hal_regs::kAbiVersion;

static_assert(kAcceleratorWindowBytes == pqfw::kMmioWindowBytes,
              "accelerator window must match the firmware MMIO contract");
static_assert(kAcceleratorBase == 0x30000000U, "accelerator base address drift");
static_assert(sizeof(hal_regs::DescriptorSlot) == kDescriptorSlotBytes,
              "descriptor ABI size drift");
static_assert(sizeof(hal_regs::CompletionSlot) == kCompletionSlotBytes,
              "completion ABI size drift");
static_assert(kH2dRingBytes == kH2dRingEntries * kDescriptorSlotBytes,
              "H2D ring must be sized from the real descriptor");
static_assert(kD2hRingBytes == kD2hRingEntries * kCompletionSlotBytes,
              "D2H ring must be sized from the real completion");
static_assert(hal_regs::kOtpAbsoluteOffset + hal_regs::kOtpBytes <=
                      hal_regs::kMailboxWindowOffset ||
                  hal_regs::kOtpAbsoluteOffset >=
                      hal_regs::kMailboxWindowOffset + hal_regs::kMailboxWindowBytes,
              "OTP must never live in the mailbox window");
static_assert(hal_regs::kKeyVaultWindowOffset +
                      hal_regs::kKeyVaultWindowBytes <=
                  hal_regs::kReservedWindowOffset,
              "key vault must precede the reserved window");

}  // namespace abi
}  // namespace pqfw

#endif  // PQFW_ABI_PQFORGE_HAL_REGS_HPP
