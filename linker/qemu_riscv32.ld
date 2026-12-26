/* Bare-metal linker script for qemu-system-riscv32 `virt` (RV32IMAC).
 *
 * qemu `virt` memory map used here:
 *   RAM           0x8000_0000  (qemu defaults to 128 MiB; this image claims 2 MiB)
 *   UART0 16550   0x1000_0000  (driver in bsp/qemu_riscv32/uart16550.cpp)
 *   test finisher 0x0010_0000  (written by _start, exits qemu)
 *
 * One RAM region holds code, rodata, data, bss, the CSP reservation, a
 * 4 KiB stack underflow guard, the platform stack (320 KiB declared for
 * qemu_riscv32, ADR 0008) and the canary reservation. qemu loads ELF segments
 * at their virtual addresses, so .data is loaded in place (LMA == VMA); _start
 * still performs the standard .data copy so a different LMA would keep
 * working.
 *
 * The CSP and canary regions are kept for parity with linker/host_sim.ld.
 * On qemu there is no PMP/MMU protection for them: they are reservations,
 * not enforced guard pages. No heap exists.
 */

ENTRY(_start)

/* Declared stack budget for this platform (ADR 0008). The value comes from
 * the single table in config/stack_budgets.txt (320 KiB for qemu_riscv32; FN-DSA keygen workspace regression pending) and
 * the 64 KiB floor stays asserted. A stack measurement image may enlarge the
 * reservation through _stack_measure_size for instrumentation only; it is
 * not the budget. */
_stack_budget = 0x50000; /* 320 KiB, qemu_riscv32 declaration (ADR 0008) */
_stack_size = DEFINED(_stack_measure_size) ? _stack_measure_size : _stack_budget;

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80000000,
                LENGTH = DEFINED(_ram_measure_length) ? _ram_measure_length : 2M
}

SECTIONS
{
    .text : ALIGN(4)
    {
        _stext = .;
        KEEP(*(.text._start))
        *(.text .text.*)
        . = ALIGN(4);
        _etext = .;
    } > RAM

    /* Constants are a separate output section so PMP can map them read-only.
     * The symbols are consumed by bsp/qemu_riscv32/pmp.cpp. */
    .rodata : ALIGN(4)
    {
        _srodata = .;
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        . = ALIGN(4);
        _erodata = .;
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

    /* Critical security parameter reservation: the full normative 16 KiB
     * region is reserved so PMP can map it read/write, never execute, even
     * when the image carries no CSP data. */
    .csp_ram (NOLOAD) : ALIGN(4)
    {
        _scsp = .;
        *(.csp_ram .csp_ram.*)
        . = ALIGN(4);
        _csp_content_end = .;
        . = _scsp + 16K;
        _ecsp = .;
    } > RAM

    /* No-access guard page below the stack: the stack grows down from
     * _estack, so an underflow leaves the stack region here rather than
     * running into the CSP reservation. PMP maps [ecsp, sstack) no-access. */
    .stack_guard (NOLOAD) : ALIGN(4)
    {
        _sstack_guard = .;
        . = . + 0x1000;
        _estack_guard = .;
    } > RAM

    /* Platform stack (320 KiB for qemu_riscv32; FN-DSA keygen workspace regression pending), growing down from _estack. */
    .stack (NOLOAD) : ALIGN(16)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(16);
        _estack = .;
    } > RAM

    /* Canary reservation above the stack. The extra guard window gives PMP a
     * non-empty no-access region; software must never legitimately touch it. */
    .canary (NOLOAD) : ALIGN(4)
    {
        _scanary_start = .;
        KEEP(*(.canary))
        . = ALIGN(4);
        . = . + 0x1000;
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
    ASSERT(_csp_content_end <= _ecsp,
           "ERROR: critical security parameter content exceeds its 16 KiB region")
    ASSERT(_estack <= _scanary_start,
           "ERROR: stack allocation infringes the canary region")
    ASSERT(_stack_budget >= 0x10000,
           "ERROR: stack budget is below the locked 64 KiB floor")
    ASSERT(_stack_budget == 0x50000,
           "ERROR: qemu_riscv32 declares a 320 KiB stack budget (ADR 0008)")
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
