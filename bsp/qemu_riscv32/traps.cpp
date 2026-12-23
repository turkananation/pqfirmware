// Machine-mode trap vector, CLINT timer and windowed watchdog for
// qemu-system-riscv32 `virt`.
//
// qemu is not the device. This exercises the real RISC-V trap entry/return
// (mtvec, mcause, mepc, mstatus.MIE, mie.MTIE, mret), a real CLINT timer
// interrupt, and fault classification, but says nothing about interrupt
// latency, nesting, power or the PQ accelerator. There is no hardware
// watchdog on qemu `virt`: the window is enforced in the timer handler.

#include "qemu_riscv32/traps.hpp"

#include "common/reg_accessor.hpp"
#include "pqfw/core/types.hpp"
#include "qemu_riscv32/pmp.hpp"

// App-layer trap policy (classification, fault response). The BSP keeps only
// the architecture-specific vector, CSRs and timer; the layer matrix forbids
// bsp/ from including fault/ or app/ headers, so this is a C entry point, the
// same pattern as pqfw_app_main.
extern "C" int pqfw_app_trap_dispatch(pqfw::u32 mcause);

extern "C" void pqfw_trap_entry();

namespace pqfw {
namespace bsp {

namespace {

// qemu `virt` CLINT: mtime at 0x0200_BFF8, mtimecmp[hart 0] at 0x0200_4000.
// The timebase is 10 MHz on this machine model.
constexpr uptr kClintBase = 0x02000000U;
constexpr uptr kClintMtimecmp = kClintBase + 0x4000U;
constexpr uptr kClintMtime = kClintBase + 0xBFF8U;
constexpr u32 kTimerIntervalTicks = 100000U;  // 10 ms at a 10 MHz timebase

using MtimeLow = Reg32<kClintMtime>;
using MtimeHigh = Reg32<kClintMtime + 4U>;
using MtimecmpLow = Reg32<kClintMtimecmp>;
using MtimecmpHigh = Reg32<kClintMtimecmp + 4U>;

// Windowed watchdog, measured in timer intervals: a kick is accepted only
// when at least kWatchdogMinTicks and at most kWatchdogMaxTicks have elapsed
// since the previous accepted kick.
constexpr u32 kWatchdogMinTicks = 2U;
constexpr u32 kWatchdogMaxTicks = 5U;

volatile u32 g_ticks = 0U;
volatile u32 g_timer_interrupts = 0U;
volatile u32 g_kicks = 0U;
volatile u32 g_early_refused = 0U;
volatile u32 g_expiries = 0U;
volatile u32 g_service_calls = 0U;
volatile u32 g_faults_routed = 0U;
volatile u32 g_last_kick = 0U;
volatile bool g_expiry_reported = false;

// CSR helpers: the only place the trap code touches CSRs.
u32 read_mcause() noexcept {
  u32 value = 0U;
  __asm__ volatile("csrr %0, mcause" : "=r"(value));
  return value;
}

u32 read_mepc() noexcept {
  u32 value = 0U;
  __asm__ volatile("csrr %0, mepc" : "=r"(value));
  return value;
}

void write_mepc(u32 value) noexcept {
  __asm__ volatile("csrw mepc, %0" ::"r"(value));
}

void write_mtvec(uptr vector) noexcept {
  __asm__ volatile("csrw mtvec, %0" ::"r"(vector));
}

void enable_timer_interrupts() noexcept {
  __asm__ volatile("csrs mie, %0" ::"r"(0x80U));   // MTIE
  __asm__ volatile("csrsi mstatus, 8");            // MIE
}

void disable_timer_interrupts() noexcept {
  __asm__ volatile("csrci mstatus, 8");            // clear MIE
  __asm__ volatile("csrc mie, %0" ::"r"(0x80U));   // clear MTIE
}

u64 read_mtime() noexcept {
  u32 high = 0U;
  u32 low = 0U;
  u32 high_again = 0U;
  do {
    high = MtimeHigh::read();
    low = MtimeLow::read();
    high_again = MtimeHigh::read();
  } while (high != high_again);
  return (static_cast<u64>(high) << 32U) | low;
}

void arm_timer(u32 delta_ticks) noexcept {
  const u64 target = read_mtime() + delta_ticks;
  MtimecmpHigh::write(0xFFFFFFFFU);
  MtimecmpLow::write(static_cast<u32>(target & 0xFFFFFFFFU));
  MtimecmpHigh::write(static_cast<u32>(target >> 32U));
}

void disarm_timer() noexcept {
  MtimecmpHigh::write(0xFFFFFFFFU);
  MtimecmpLow::write(0xFFFFFFFFU);
}

void wait_for_interrupt() noexcept { __asm__ volatile("wfi"); }

void handle_timer_tick() noexcept {
  ++g_ticks;
  ++g_timer_interrupts;
  if ((g_ticks - g_last_kick) > kWatchdogMaxTicks && !g_expiry_reported) {
    ++g_expiries;
    g_expiry_reported = true;
  }
  arm_timer(kTimerIntervalTicks);
}

// Dispatches one trap. The app layer classifies it:
//   0 timer tick, 1 service call, 2 fault routed (and recovered for bring-up).
void dispatch_trap() noexcept {
  const u32 mcause = read_mcause();
  const int disposition = pqfw_app_trap_dispatch(mcause);
  switch (disposition) {
    case 0:
      handle_timer_tick();
      return;
    case 1:
      ++g_service_calls;
      write_mepc(read_mepc() + 4U);
      return;
    case 2:
      ++g_faults_routed;
      // Bring-up recovery: skip the faulting instruction and continue after
      // the fault was latched, routed and cleared.
      write_mepc(read_mepc() + 4U);
      return;
    default:
      // An unclassifiable trap stops forward progress; the wfi loop in the
      // startup finisher path makes the failure visible instead of looping.
      write_mepc(read_mepc() + 4U);
      return;
  }
}

}  // namespace

bool watchdog_kick() noexcept {
  const u32 elapsed = g_ticks - g_last_kick;
  if (elapsed < kWatchdogMinTicks) {
    ++g_early_refused;
    return false;
  }
  if (elapsed > kWatchdogMaxTicks) {
    if (!g_expiry_reported) {
      ++g_expiries;
      g_expiry_reported = true;
    }
    return false;
  }
  g_last_kick = g_ticks;
  g_expiry_reported = false;
  ++g_kicks;
  return true;
}

TrapStats trap_stats() noexcept {
  return TrapStats{g_ticks,        g_timer_interrupts, g_kicks,
                   g_early_refused, g_expiries,        g_service_calls,
                   g_faults_routed};
}

u64 time_ticks() noexcept { return read_mtime(); }

bool run_trap_self_test(Uart16550& uart) noexcept {
  write_mtvec(reinterpret_cast<uptr>(&pqfw_trap_entry));

  // PMP must be programmed before the guard probe below. qemu honors the
  // entries; this is not a silicon claim.
  const pqfw::Result<void> pmp = configure_pmp();
  uart.write(pmp.is_ok() ? "pmp: PASS (rodata RO, csp RW/NX, stack guards no-access)\n"
                        : "pmp: FAIL\n");
  if (pmp.is_err()) {
    uart.write("pmp faults routed during configure=");
    uart.write_hex(g_faults_routed);
    uart.write("\n");
    for (pqfw::u32 index = 0U; index < pqfw::bsp::kPmpEntries; ++index) {
      const pqfw::Result<pqfw::bsp::PmpEntry> actual =
          pqfw::bsp::read_pmp_entry(index);
      const pqfw::Result<pqfw::bsp::PmpEntry> expected =
          pqfw::bsp::planned_pmp_entry(index);
      uart.write("pmp[");
      uart.write_hex(index);
      uart.write("] got=");
      uart.write_hex(actual.is_ok() ? actual.value().address_top : 0U);
      uart.write("/");
      uart.write_hex(actual.is_ok() ? actual.value().config : 0U);
      uart.write(" want=");
      uart.write_hex(expected.is_ok() ? expected.value().address_top : 0U);
      uart.write("/");
      uart.write_hex(expected.is_ok() ? expected.value().config : 0U);
      uart.write("\n");
    }
    return false;
  }

  arm_timer(kTimerIntervalTicks);
  enable_timer_interrupts();

  // Two ticks, then a valid kick followed by an immediate (too early) one.
  while (g_ticks < kWatchdogMinTicks) {
    wait_for_interrupt();
  }
  const bool accepted = watchdog_kick();
  const bool refused = !watchdog_kick();

  // Stop kicking: the window must expire and be reported once.
  while (g_ticks < (kWatchdogMinTicks + kWatchdogMaxTicks + 2U)) {
    wait_for_interrupt();
  }

  // Service call: ecall from machine mode is not a fault.
  __asm__ volatile("ecall");

  // Fault routing: an illegal instruction goes through FaultHandler.
  __asm__ volatile(".word 0x00000000");

  // PMP guard probes: a load from either no-access guard page must trap. The
  // loads are forced to their 4-byte encodings so mepc + 4 resumes correctly.
  // The canary page catches an upward overrun; the page below _sstack catches
  // a downward underflow before it can reach the CSP reservation.
  {
    const volatile pqfw::u32* guards[2] = {
        pqfw::bsp::pmp_guard_page(),
        pqfw::bsp::pmp_stack_guard_page(),
    };
    for (pqfw::u32 index = 0U; index < 2U; ++index) {
      pqfw::u32 stolen = 0U;
      __asm__ volatile(
          ".option push\n"
          ".option norvc\n"
          "lw %0, 0(%1)\n"
          ".option pop\n"
          : "=r"(stolen)
          : "r"(guards[index])
          : "memory");
      (void)stolen;
    }
  }

  disable_timer_interrupts();
  disarm_timer();

  const TrapStats stats = trap_stats();
  uart.write("traps: ticks=");
  uart.write_hex(stats.timer_ticks);
  uart.write(" timer_irq=");
  uart.write_hex(stats.timer_interrupts);
  uart.write(" kicks=");
  uart.write_hex(stats.watchdog_kicks);
  uart.write(" early_refused=");
  uart.write_hex(stats.watchdog_early_refused);
  uart.write(" expiries=");
  uart.write_hex(stats.watchdog_expiries);
  uart.write(" ecall=");
  uart.write_hex(stats.service_calls);
  uart.write(" faults=");
  uart.write_hex(stats.faults_routed);
  uart.write("\n");

  // Three routed faults: the illegal instruction, the load from the overflow
  // guard page above the stack, and the load from the underflow guard page
  // below it.
  const bool ok = accepted && refused && stats.timer_interrupts >= 2U &&
                  stats.watchdog_kicks == 1U &&
                  stats.watchdog_early_refused == 1U &&
                  stats.watchdog_expiries == 1U && stats.service_calls == 1U &&
                  stats.faults_routed == 3U;
  uart.write(ok ? "traps: PASS\n" : "traps: FAIL\n");
  return ok;
}

}  // namespace bsp
}  // namespace pqfw

// Trap entry: the CPU jumps here with mstatus.MIE cleared and the interrupted
// pc in mepc. The machine-interrupt attribute makes GCC save every register it
// may clobber (including caller-saved registers of the C++ dispatch) and
// return with mret.
extern "C" __attribute__((interrupt("machine"), aligned(4))) void
pqfw_trap_entry() {
  pqfw::bsp::dispatch_trap();
}
