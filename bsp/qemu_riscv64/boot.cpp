// RV64GC boot main for qemu-system-riscv64 `virt`.
//
// Prints a short banner on UART0, runs the shared application session and
// returns its pass code to startup.cpp, which maps it onto the SiFive test
// finisher: 0 is a pass, anything else is the pqfw Error value that failed.
//
// The 16550 UART driver is the one from bsp/qemu_riscv32 (same qemu `virt`
// UART0 at 0x1000_0000); only the banner differs.

#include "qemu_riscv32/uart16550.hpp"

extern "C" int pqfw_app_main();

extern "C" int pqfw_boot_main() {
  pqfw::bsp::Uart16550 uart;
  uart.initialize();
  uart.write("PQFirmware M1: RV64GC on qemu-system-riscv64 virt\n");
  uart.write("uart0: 16550 @ 0x10000000, test finisher @ 0x00100000\n");

  const int code = pqfw_app_main();
  if (code == 0) {
    uart.write("boot: PASS\n");
  } else {
    uart.write("boot: FAIL error=");
    uart.write_hex(static_cast<pqfw::u32>(code));
    uart.write("\n");
  }
  return code;
}
