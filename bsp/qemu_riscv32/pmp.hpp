#ifndef PQFW_BSP_QEMU_RISCV32_PMP_HPP
#define PQFW_BSP_QEMU_RISCV32_PMP_HPP

// RV32 physical memory protection for the regions the firmware cares about.
//
// Seven TOR entries in increasing address order (no power-of-two alignment
// requirement):
//   0 [0, rodata)             RWX - ROM, UART, CLINT and the test finisher
//                                   stay reachable in machine mode
//   1 [rodata, rodata_end)    R   - read-only constants
//   2 [rodata_end, csp)       RW  - data, bss
//   3 [csp, csp_end)          RW  - critical security parameters, never execute
//   4 [csp_end, stack)        none - stack underflow guard page
//   5 [stack, stack_end)      RW  - the platform stack (64 KiB on qemu_riscv32, ADR 0008)
//   6 [stack_end, canary_end) none - stack overflow guard page
//
// The stack grows down from _estack, so entry 4 is the page an overflow would
// cross first; entry 6 catches an upward overrun. Unmatched addresses keep the
// machine-mode default (allowed), so no entry is needed for the accelerator
// window or OTP. This is qemu's PMP model, not a silicon claim: qemu honors
// the entries, but nothing here says anything about timing, lock bits or side
// channels.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace bsp {

// Number of TOR entries programmed.
inline constexpr u32 kPmpEntries = 7U;

struct PmpEntry {
  u32 address_top;  // byte address of the top of the TOR range
  u8 config;        // R/W/X/A bits as programmed
};

// Programs pmpaddr0..6 then pmpcfg0/pmpcfg1 and verifies the read-back.
[[nodiscard]] Result<void> configure_pmp() noexcept;

// Reads back one programmed entry from the CSRs.
[[nodiscard]] Result<PmpEntry> read_pmp_entry(u32 index) noexcept;

// The entry the linker layout calls for, independent of the CSRs.
[[nodiscard]] Result<PmpEntry> planned_pmp_entry(u32 index) noexcept;

// First byte of the no-access overflow guard page (above the stack), for the
// trap probe.
[[nodiscard]] const volatile u32* pmp_guard_page() noexcept;

// First byte of the no-access underflow guard page (below the stack, above
// the CSP reservation), for the trap probe.
[[nodiscard]] const volatile u32* pmp_stack_guard_page() noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_RISCV32_PMP_HPP
