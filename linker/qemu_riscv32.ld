/* Bare-metal linker script for qemu-system-riscv32 `virt` (RV32IMAC).
 *
 * qemu `virt` memory map used here:
 *   RAM           0x8000_0000  (qemu defaults to 128 MiB; this image claims 1 MiB)
 *   UART0 16550   0x1000_0000  (driver in bsp/qemu_riscv32/uart16550.cpp)
 *   test finisher 0x0010_0000  (written by _start, exits qemu)
 *
 * One RAM region holds code, rodata, data, bss, the CSP reservation, the
 * 64 KiB stack and the canary reservation. qemu loads ELF segments at their
 * virtual addresses, so .data is loaded in place (LMA == VMA); _start still
 * performs the standard .data copy so a different LMA would keep working.
 *
 * The CSP and canary regions are kept for parity with linker/host_sim.ld.
 * On qemu there is no PMP/MMU protection for them: they are reservations,
 * not enforced guard pages. No heap exists.
 */

ENTRY(_start)

_stack_size = 0x10000; /* 64 KiB, normative */

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 1M
}

SECTIONS
{
    .text : ALIGN(4)
    {
        _stext = .;
        KEEP(*(.text._start))
        *(.text .text.*)
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(4);
        _etext = .;
    } > RAM

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.sdata .sdata.*)
        *(.data .data.*)
        *(.data.rel.ro .data.rel.ro.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4)
    {
        _sbss = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM

    /* Critical security parameter reservation, kept from host_sim.ld. */
    .csp_ram (NOLOAD) : ALIGN(4)
    {
        _scsp = .;
        *(.csp_ram .csp_ram.*)
        . = ALIGN(4);
        _ecsp = .;
    } > RAM

    /* 64 KiB normative stack, growing down from _estack. */
    .stack (NOLOAD) : ALIGN(16)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(16);
        _estack = .;
    } > RAM

    /* Canary reservation above the stack, kept from host_sim.ld. Without an
     * MPU/PMP it is checked only by software that reads the symbols. */
    .canary (NOLOAD) : ALIGN(4)
    {
        _scanary_start = .;
        KEEP(*(.canary))
        . = ALIGN(4);
        _scanary_end = .;
    } > RAM

    /* Heap trap: anything that would create a heap section is discarded and
     * the ASSERTs below turn a pull-in into a link error. */
    /DISCARD/ :
    {
        *(.heap*)
        *(.malloc*)
        *(.init_array*)
        *(.fini_array*)
        *(.eh_frame*)
    }

    ASSERT(SIZEOF(.csp_ram) <= 16K,
           "ERROR: critical security parameter RAM exceeds its 16 KiB region")
    ASSERT(_estack <= _scanary_start,
           "ERROR: stack allocation infringes the canary region")
    ASSERT(_stack_size == 0x10000,
           "ERROR: stack reservation must equal the 64 KiB normative budget")
    ASSERT(SIZEOF(.stack) == _stack_size,
           "ERROR: stack reservation was not fully realized")
    ASSERT(!DEFINED(malloc), "ERROR: heap allocator linked into firmware")
    ASSERT(!DEFINED(_Znwm), "ERROR: operator new linked into firmware")
    ASSERT(!DEFINED(_ZdlPv), "ERROR: operator delete linked into firmware")
}
