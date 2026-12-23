// RV64GC boot main for qemu-system-riscv64 `virt`.
//
// Prints a short banner on UART0, runs the shared application session and
// returns its pass code to startup.cpp, which maps it onto the SiFive test
// finisher: 0 is a pass, anything else is the pqfw Error value that failed.
//
// The 16550 UART driver is the one from bsp/qemu_riscv32 (same qemu `virt`
// UART0 at 0x1000_0000); only the banner differs.
//
// With -DPQFW_STACK_MEASURE (the `run-firmware-riscv64-measure` target) the
// free stack is painted 0xA5 before the session and scanned afterwards, so the
// whole-boot high-water is printed. The normal image is unchanged.

#include "qemu_riscv32/uart16550.hpp"

#if defined(PQFW_STACK_MEASURE)
#include "common/linker_symbols.hpp"
#endif

extern "C" int pqfw_app_main();

#if defined(PQFW_STACK_MEASURE)
namespace {

constexpr pqfw::u8 kStackPaint = 0xA5U;

pqfw::uptr stack_pointer() noexcept {
  pqfw::uptr sp = 0U;
  __asm__ volatile("mv %0, sp" : "=r"(sp));
  return sp;
}

// Paints the unused stack below the current frame; the lowest modified byte
// afterwards gives the whole-boot high-water mark.
pqfw::uptr paint_stack() noexcept {
  const pqfw::uptr sp = stack_pointer();
  volatile pqfw::u8* cursor = reinterpret_cast<volatile pqfw::u8*>(_sstack);
  volatile pqfw::u8* const limit = reinterpret_cast<volatile pqfw::u8*>(sp);
  while (cursor < limit) {
    *cursor = kStackPaint;
    ++cursor;
  }
  return sp;
}

pqfw::u32 stack_used_bytes(pqfw::uptr painted_from) noexcept {
  const volatile pqfw::u8* base =
      reinterpret_cast<const volatile pqfw::u8*>(_sstack);
  const volatile pqfw::u8* limit =
      reinterpret_cast<const volatile pqfw::u8*>(painted_from);
  for (const volatile pqfw::u8* cursor = base; cursor < limit; ++cursor) {
    if (*cursor != kStackPaint) {
      return static_cast<pqfw::u32>(_estack - cursor);
    }
  }
  return static_cast<pqfw::u32>(_estack - limit);
}

}  // namespace
#endif

extern "C" int pqfw_boot_main() {
  pqfw::bsp::Uart16550 uart;
  uart.initialize();
  uart.write("PQFirmware M1: RV64GC on qemu-system-riscv64 virt\n");
  uart.write("uart0: 16550 @ 0x10000000, test finisher @ 0x00100000\n");

#if defined(PQFW_STACK_MEASURE)
  const pqfw::uptr painted_from = paint_stack();
#endif
  const int code = pqfw_app_main();
  if (code == 0) {
    uart.write("boot: PASS\n");
  } else {
    uart.write("boot: FAIL error=");
    uart.write_hex(static_cast<pqfw::u32>(code));
    uart.write("\n");
  }
#if defined(PQFW_STACK_MEASURE)
  uart.write("stack high-water: ");
  uart.write_hex(stack_used_bytes(painted_from));
  uart.write(" of 65536 bytes\n");
#endif
  return code;
}
