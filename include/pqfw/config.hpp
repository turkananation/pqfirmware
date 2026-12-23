#ifndef PQFW_CONFIG_HPP
#define PQFW_CONFIG_HPP

// Compile-time configuration for the pqfirmware layered core.
//
// Every value here is a constant expression: nothing is read from the
// environment, no dynamic allocation is implied, and the firmware image has
// no configuration data in RAM. Target selection is a build-system define
// (see cmake/target_select.cmake in the architecture sketch); the source code
// never branches on a target macro outside bsp/<target>/.

#include <cstddef>
#include <cstdint>

namespace pqfw {

// Version of the firmware foundation (not the pqforge_hal ABI version).
inline constexpr std::uint32_t kFirmwareVersionMajor = 0U;
inline constexpr std::uint32_t kFirmwareVersionMinor = 2U;
inline constexpr std::uint32_t kFirmwareVersionPatch = 0U;

// Normative embedded stack budget. The owner-locked roadmap fixes this at
// 64 KiB; earlier drafts used 40 KiB. The linker script reserves exactly this
// much and scripts/check_stack_budget.py enforces it.
inline constexpr std::size_t kStackBudgetBytes = 64U * 1024U;

// Dedicated Critical Security Parameter region (architecture sketch: 16 KiB).
inline constexpr std::size_t kCspRegionBytes = 16U * 1024U;

// Guard page mapped read-only immediately above the stack.
inline constexpr std::size_t kCanaryPageBytes = 4U * 1024U;

// 64 KiB accelerator window, matching pqforge_hal schema version 1.
inline constexpr std::uint32_t kMmioWindowBytes = 0x00010000U;

// Transport frame geometry, matching pqforge_hal transport version 1.
// The payload limit is sized for the largest PQCore C ABI output that a
// command can return: the 17,088-byte SLH-DSA-128f signature plus the
// command id and a bounded message.
inline constexpr std::size_t kFrameHeaderBytes = 12U;
inline constexpr std::size_t kFrameCrcBytes = 4U;
inline constexpr std::size_t kMaxPayloadBytes = 0x6000U;
inline constexpr std::size_t kMaxFrameBytes =
    kFrameHeaderBytes + kMaxPayloadBytes + kFrameCrcBytes;

// Fixed capacities: every container in the firmware is bounded by one of
// these, so no loop depends on external input for its iteration limit.
inline constexpr std::size_t kMaxZeroizeRegions = 16U;
inline constexpr std::size_t kMaxMpuRegions = 8U;
inline constexpr std::size_t kMaxKeySlots = 8U;
inline constexpr std::size_t kMaxCommands = 16U;
inline constexpr std::size_t kAuditLogEntries = 32U;
inline constexpr std::size_t kMaxSelfTests = 8U;
inline constexpr std::size_t kMaxMeasurements = 8U;
inline constexpr std::size_t kMaxBootStages = 4U;
inline constexpr std::uint32_t kReplayWindowBits = 64U;
inline constexpr std::size_t kHashBytes = 32U;
inline constexpr std::size_t kImageHeaderBytes = 256U;
inline constexpr std::size_t kImageSignatureBytes = 196U;
// Upper bound on a boot image payload this scaffold will hash and verify in
// one bounded pass. Larger images need a streaming hash design.
inline constexpr std::size_t kMaxBootPayloadBytes = 4096U;

// Stack painting pattern used by fault/stack_canary.hpp to measure high
// water marks in host tests.
inline constexpr std::uint8_t kStackPaintByte = 0xA5U;

// Processor selection. 0 is the host simulator; the other values are the
// documented bring-up order. Only bsp/<target>/ may consume this value.
enum class TargetPlatform : std::uint8_t {
  kHostSim = 0,
  kSimVerilator = 1,
  kFpgaKintex7 = 2,
  kAsicSky130Caravel = 3,
  kAsicSky90Fd = 4,
};

#if !defined(PQFW_TARGET)
#define PQFW_TARGET 0
#endif

inline constexpr TargetPlatform kTargetPlatform =
    static_cast<TargetPlatform>(PQFW_TARGET);

}  // namespace pqfw

#endif  // PQFW_CONFIG_HPP
