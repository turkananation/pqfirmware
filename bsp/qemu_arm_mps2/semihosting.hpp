#ifndef PQFW_BSP_QEMU_ARM_MPS2_SEMIHOSTING_HPP
#define PQFW_BSP_QEMU_ARM_MPS2_SEMIHOSTING_HPP

// Minimal ARM semihosting debug channel for the Cortex-M3 qemu image.
//
// qemu-system-arm -semihosting implements the ARM semihosting calls behind
// `bkpt 0xAB`: SYS_WRITE0 for text output and SYS_EXIT to end the run. This is
// a debug channel, not a UART: on real silicon it only exists with a
// debugger attached, and it is used here for the banner and the pass/fail
// exit code.

#include <cstdint>

namespace pqfw {
namespace bsp {
namespace semihost {

constexpr std::uint32_t kSysWrite0 = 0x04U;
constexpr std::uint32_t kSysExit = 0x18U;
// ADP_Stopped_ApplicationExit: qemu exits 0 for this reason.
constexpr std::uint32_t kAdpStoppedApplicationExit = 0x20026U;
// ADP_Stopped_RunTimeErrorUnknown: qemu exits non-zero for this reason.
constexpr std::uint32_t kAdpStoppedRunTimeErrorUnknown = 0x20023U;

// One semihosting call: operation in r0, argument in r1. The debug agent may
// write a return value into r0, so both registers are read-write operands:
// declaring them as plain inputs would let the compiler reuse stale values
// across calls.
inline void call(std::uint32_t operation, const void* argument) noexcept {
  register std::uint32_t r0 __asm__("r0") = operation;
  register const void* r1 __asm__("r1") = argument;
  __asm__ volatile("bkpt 0xAB" : "+r"(r0), "+r"(r1) : : "memory");
}

// SYS_WRITE0: write a NUL-terminated string to the debug console.
inline void write0(const char* text) noexcept { call(kSysWrite0, text); }

// SYS_EXIT: stop the target with a reason code. Never returns.
[[noreturn]] inline void exit(std::uint32_t reason) noexcept {
  register std::uint32_t r0 __asm__("r0") = kSysExit;
  register std::uint32_t r1 __asm__("r1") = reason;
  __asm__ volatile("bkpt 0xAB" : "+r"(r0), "+r"(r1) : : "memory");
  for (;;) {
  }
}

}  // namespace semihost
}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_ARM_MPS2_SEMIHOSTING_HPP
