// Freestanding RV64GC entry point for qemu-system-riscv64 `virt`.
//
// The image is linked with -nostdlib, so this is the only startup code: it
// installs the platform stack from the linker script, copies .data from its
// load address, zeroes .bss, calls the boot main and reports the result
// through the SiFive test finisher at 0x0010_0000. qemu turns a finisher
// write into the process exit status: 0x5555 exits 0, (code << 16) | 0x3333
// exits non-zero. Without the finisher qemu would keep running.
//
// RV64 differs from the RV32 startup in bsp/qemu_riscv32 only in the
// register width: 8-byte ld/sd copies and an 8-byte-aligned linker layout.

extern "C" int pqfw_boot_main();

extern "C" __attribute__((naked, noreturn, used,
                          section(".text._start"))) void _start() {
  // Basic asm only: a naked function has no compiler-generated prologue, so
  // nothing may touch the stack before sp is installed.
  __asm__ volatile(
      // Stack top and .data bounds come from linker/qemu_riscv64.ld.
      "la sp, _estack\n"
      // Copy .data from its load address to RAM. qemu loads the ELF
      // segments, so the copy is a no-op when LMA == VMA, but it keeps the
      // startup correct if the image is ever loaded at a different LMA.
      "la t0, _sdata\n"
      "la t1, _edata\n"
      "la t2, _sidata\n"
      "1:\n"
      "bgeu t0, t1, 2f\n"
      "ld t3, 0(t2)\n"
      "sd t3, 0(t0)\n"
      "addi t0, t0, 8\n"
      "addi t2, t2, 8\n"
      "j 1b\n"
      "2:\n"
      // Zero .bss; the linker script keeps it 8-byte aligned.
      "la t0, _sbss\n"
      "la t1, _ebss\n"
      "li t2, 0\n"
      "3:\n"
      "bgeu t0, t1, 4f\n"
      "sd t2, 0(t0)\n"
      "addi t0, t0, 8\n"
      "j 3b\n"
      "4:\n"
      // a0 = 0 on success, otherwise the failing pqfw Error value.
      "call pqfw_boot_main\n"
      "li t0, 0x00100000\n"
      "beqz a0, 5f\n"
      "slli a0, a0, 16\n"
      "li t1, 0x3333\n"
      "or a0, a0, t1\n"
      "sw a0, 0(t0)\n"
      "j 6f\n"
      "5:\n"
      "li t1, 0x5555\n"
      "sw t1, 0(t0)\n"
      "6:\n"
      // Parked: the finisher write above already ended the qemu process.
      "wfi\n"
      "j 6b\n");
}
