// Freestanding Cortex-M3 entry for qemu-system-arm `mps2-an385`.
//
// Cortex-M hardware takes the initial SP and the reset PC from the first two
// words of the vector table, so .vectors must be the first section of the
// image. Reset_Handler installs the platform stack from the linker script,
// copies .data, zeroes .bss and hands off to reset_main, which runs the boot
// main and terminates through ARM semihosting (no UART, no interrupts).
//
// This is a small bring-up image, not a product bootloader: no MPU, no
// exception priorities, no watchdog.

#include <cstdint>

#include "semihosting.hpp"

extern "C" int pqfw_boot_main();

extern "C" {
// Linker symbols from linker/qemu_arm_mps2.ld. _estack is a stack address,
// declared as a function symbol only so the vector table can hold it without
// a pointer-to-integer cast; it is never called.
void _estack();
extern std::uint32_t _sidata;
extern std::uint32_t _sdata;
extern std::uint32_t _edata;
extern std::uint32_t _sbss;
extern std::uint32_t _ebss;
void Reset_Handler();
void Default_Handler();
}

namespace {

using Vector = void (*)();

// Cortex-M3 exception table (16 entries). Entry 0 is the initial SP, entry 1
// the reset handler; everything else parks in Default_Handler.
__attribute__((section(".vectors"), used))
const Vector kVectorTable[16] = {
    &_estack,          // initial SP
    &Reset_Handler,    // reset
    &Default_Handler,  // NMI
    &Default_Handler,  // HardFault
    &Default_Handler,  // MemManage
    &Default_Handler,  // BusFault
    &Default_Handler,  // UsageFault
    nullptr,           // reserved
    nullptr,           // reserved
    nullptr,           // reserved
    nullptr,           // reserved
    &Default_Handler,  // SVCall
    &Default_Handler,  // DebugMonitor
    nullptr,           // reserved
    &Default_Handler,  // PendSV
    &Default_Handler,  // SysTick
};

}  // namespace

extern "C" __attribute__((noreturn, used)) void Default_Handler() {
  // A fault parks the image: report through semihosting and fail the run.
  pqfw::bsp::semihost::write0("boot: FAIL unhandled exception\n");
  pqfw::bsp::semihost::exit(
      pqfw::bsp::semihost::kAdpStoppedRunTimeErrorUnknown);
}

extern "C" __attribute__((naked, noreturn, used,
                          section(".text.reset"))) void Reset_Handler() {
  // Basic asm only: a naked function has no compiler-generated prologue.
  __asm__ volatile(
      // qemu's -kernel path is not the silicon reset sequence, so install
      // the stack pointer explicitly instead of relying on vector[0].
      "ldr r0, =_estack\n"
      "mov sp, r0\n"
      "bl reset_main\n"
      "b .\n");
}

// Named exactly as referenced from the Reset_Handler asm, hence extern "C".
// `used` keeps it when only the assembler names it.
extern "C" __attribute__((noreturn, used)) void reset_main() {
  // Copy .data from its load address and zero .bss, word at a time; the
  // linker script keeps both 4-byte aligned.
  const std::uint32_t* source = &_sidata;
  for (std::uint32_t* destination = &_sdata; destination < &_edata;
       ++destination) {
    *destination = *source;
    ++source;
  }
  for (std::uint32_t* destination = &_sbss; destination < &_ebss;
       ++destination) {
    *destination = 0U;
  }

  const int code = pqfw_boot_main();
  if (code == 0) {
    pqfw::bsp::semihost::exit(pqfw::bsp::semihost::kAdpStoppedApplicationExit);
  }
  pqfw::bsp::semihost::exit(
      pqfw::bsp::semihost::kAdpStoppedRunTimeErrorUnknown);
}
