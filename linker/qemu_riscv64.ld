/* Bare-metal linker script for qemu-system-riscv64 `virt` (RV64GC).
 *
 * qemu `virt` memory map used here:
 *   RAM           0x8000_0000  (qemu defaults to 128 MiB; this image claims 2 MiB)
 *   UART0 16550   0x1000_0000  (driver shared from bsp/qemu_riscv32)
 *   test finisher 0x0010_0000  (written by _start, exits qemu)
 *
 * One RAM region holds code, rodata, data, bss, the CSP reservation, a
 * 4 KiB stack underflow guard, the platform stack (320 KiB declared for
 * qemu_riscv64, ADR 0008) and the canary reservation. qemu loads ELF segments
 * at their virtual addresses, so .data is loaded in place (LMA == VMA); _start
 * still performs the standard .data copy so a different LMA would keep
 * working.
 *
 * Unlike the RV32 script, sections are 8-byte aligned because the RV64
 * startup copies .data/.bss with ld/sd in 8-byte units.
 *
 * The CSP and canary regions are kept for parity with linker/host_sim.ld.
 * On qemu there is no PMP/MMU protection for them: they are reservations,
 * not enforced guard pages. No heap exists.
 */

ENTRY(_start)

/* Declared stack budget for this platform (ADR 0008). The value comes from
 * the single table in config/stack_budgets.txt (320 KiB for qemu_riscv64) and
 * the 64 KiB floor stays asserted. A stack measurement image may enlarge the
 * reservation through _stack_measure_size for instrumentation only; it is
 * not the budget. */
_stack_budget = 0x50000; /* 320 KiB, qemu_riscv64 declaration (ADR 0008) */
_stack_size = DEFINED(_stack_measure_size) ? _stack_measure_size : _stack_budget;

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80000000,
                LENGTH = DEFINED(_ram_measure_length) ? _ram_measure_length : 2M
}

SECTIONS
{
    .text : ALIGN(8)
    {
        _stext = .;
        KEEP(*(.text._start))
        *(.text .text.*)
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(8);
        _etext = .;
    } > RAM

    .data : ALIGN(8)
    {
        _sdata = .;
        *(.sdata .sdata.*)
        *(.data .data.*)
        *(.data.rel.ro .data.rel.ro.*)
        . = ALIGN(8);
        _edata = .;
    } > RAM
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(8)
    {
        _sbss = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        _ebss = .;
    } > RAM

    /* Critical security parameter reservation, kept from host_sim.ld. */
    .csp_ram (NOLOAD) : ALIGN(8)
    {
        _scsp = .;
        *(.csp_ram .csp_ram.*)
        . = ALIGN(8);
        _ecsp = .;
    } > RAM

    /* No-access guard page below the stack, kept for layout parity with
     * qemu_riscv32.ld (RV64 programs no PMP, so this is a reservation). */
    .stack_guard (NOLOAD) : ALIGN(4)
    {
        _sstack_guard = .;
        . = . + 0x1000;
        _estack_guard = .;
    } > RAM

    /* Platform stack (320 KiB for qemu_riscv64), growing down from _estack.
     * The RV64 ABI requires 16-byte stack alignment. */
    .stack (NOLOAD) : ALIGN(16)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(16);
        _estack = .;
    } > RAM

    /* Canary reservation above the stack, kept from host_sim.ld. Without an
     * MPU/PMP it is checked only by software that reads the symbols. */
    .canary (NOLOAD) : ALIGN(8)
    {
        _scanary_start = .;
        KEEP(*(.canary))
        . = ALIGN(8);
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
    ASSERT(_stack_budget >= 0x10000,
           "ERROR: stack budget is below the locked 64 KiB floor")
    ASSERT(_stack_budget == 0x50000,
           "ERROR: qemu_riscv64 declares a 320 KiB stack budget (ADR 0008)")
    ASSERT(DEFINED(_stack_measure_size)
               ? _stack_size == _stack_measure_size
               : _stack_size == _stack_budget,
           "ERROR: stack reservation does not equal the declared budget")
    ASSERT(SIZEOF(.stack) == _stack_size,
           "ERROR: stack reservation was not fully realized")
    ASSERT(SIZEOF(.stack_guard) == 0x1000,
           "ERROR: stack underflow guard page was not realized")
    ASSERT(!DEFINED(malloc), "ERROR: heap allocator linked into firmware")
    ASSERT(!DEFINED(_Znwm), "ERROR: operator new linked into firmware")
    ASSERT(!DEFINED(_ZdlPv), "ERROR: operator delete linked into firmware")
}
