#ifndef PQFW_BSP_QEMU_RISCV32_TRAPS_HPP
#define PQFW_BSP_QEMU_RISCV32_TRAPS_HPP

// Machine-mode trap vector, CLINT timer interrupt and windowed watchdog for
// the qemu-system-riscv32 `virt` bring-up.
//
// This is a bring-up model, not a product interrupt subsystem: one hart, one
// timer source, no RTOS, no nesting policy beyond MIE being cleared by the
// CPU on trap entry, and a watchdog window modelled on the CLINT tick because
// qemu `virt` has no watchdog device. Faults are classified by
// pqfw::fault::decide_trap and dispatched through pqfw::fault::FaultHandler.

#include "qemu_riscv32/uart16550.hpp"

namespace pqfw {
namespace bsp {

// Counter snapshot after the trap self-test.
struct TrapStats {
  u32 timer_ticks;
  u32 timer_interrupts;
  u32 watchdog_kicks;
  u32 watchdog_early_refused;
  u32 watchdog_expiries;
  u32 service_calls;
  u32 faults_routed;
};

// Installs the trap vector and runs the timer, watchdog, ecall and fault
// routing checks. Returns true when every check behaved as documented.
bool run_trap_self_test(Uart16550& uart) noexcept;

[[nodiscard]] TrapStats trap_stats() noexcept;

// CLINT mtime in ticks (10 MHz timebase on qemu `virt`). Used by the UART
// command pump for its bounded idle timeout.
[[nodiscard]] u64 time_ticks() noexcept;

// Windowed kick: accepted only inside [min, max] ticks since the last
// accepted kick. Returns whether the kick was accepted.
bool watchdog_kick() noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_RISCV32_TRAPS_HPP
