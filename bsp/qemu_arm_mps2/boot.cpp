// Cortex-M3 boot main for qemu-system-arm `mps2-an385`.
//
// Prints a short banner through ARM semihosting, runs the shared application
// session and returns its pass code to startup.cpp, which maps 0 onto the
// semihosting application-exit reason (qemu exit 0) and anything else onto a
// non-zero exit.

#include "semihosting.hpp"

extern "C" int pqfw_app_main();

extern "C" int pqfw_boot_main() {
  pqfw::bsp::semihost::write0(
      "PQFirmware M1: Cortex-M3 on qemu-system-arm mps2-an385\n");
  pqfw::bsp::semihost::write0("console: ARM semihosting, no UART\n");

  const int code = pqfw_app_main();
  if (code == 0) {
    pqfw::bsp::semihost::write0("boot: PASS\n");
  } else {
    pqfw::bsp::semihost::write0("boot: FAIL\n");
  }
  return code;
}
