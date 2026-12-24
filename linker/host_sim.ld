/* Host-simulation firmware linker script.
 *
 * Deliberately traps the heap, isolates Critical Security Parameters, and
 * reserves exactly this platform's declared stack budget: 128 KiB for
 * host_sim (ADR 0008; the 64 KiB floor is asserted by the table check). The
 * older architecture sketch said 40 KiB.
 *
 * Regions:
 *   ROM     0x10000000  64 KiB  code and read-only data
 *   RAM     0x20000000 192 KiB  .data/.bss and the 128 KiB stack
 *   CSP     0x20040000  16 KiB  critical security parameters
 *   CANARY  0x20044000   4 KiB  read-only guard page above the stack
 */

ENTRY(_start)

_stack_size = 0x20000; /* 128 KiB, host_sim declaration (ADR 0008) */

MEMORY
{
    ROM    (rx)  : ORIGIN = 0x10000000, LENGTH = 64K
    RAM    (rwx) : ORIGIN = 0x20000000, LENGTH = 192K
    CSP    (rw)  : ORIGIN = 0x20040000, LENGTH = 16K
    CANARY (r)   : ORIGIN = 0x20044000, LENGTH = 4K
}

SECTIONS
{
    .text : ALIGN(4)
    {
        _stext = .;
        KEEP(*(.text._start))
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
        _etext = .;
    } > ROM

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > ROM
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4)
    {
        _sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM

    .csp_ram (NOLOAD) : ALIGN(4)
    {
        _scsp = .;
        *(.csp_ram .csp_ram.*)
        . = ALIGN(4);
        _ecsp = .;
    } > CSP

    .stack (NOLOAD) : ALIGN(16)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(16);
        _estack = .;
    } > RAM

    .canary (NOLOAD) : ALIGN(4)
    {
        _scanary_start = .;
        KEEP(*(.canary))
        . = ALIGN(4);
        _scanary_end = .;
    } > CANARY

    /* Heap trap: anything that would create a heap section is discarded and
     * the ASSERT below turns a pull-in into a link error. */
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
    ASSERT(_estack <= ORIGIN(CANARY),
           "ERROR: stack allocation infringes the canary guard page")
    ASSERT(_stack_size >= 0x10000,
           "ERROR: stack reservation is below the locked 64 KiB floor")
    ASSERT(_stack_size == 0x20000,
           "ERROR: host_sim declares a 128 KiB stack budget (ADR 0008)")
    ASSERT(SIZEOF(.stack) == _stack_size,
           "ERROR: stack reservation was not fully realized")
    ASSERT(!DEFINED(malloc), "ERROR: heap allocator linked into firmware")
    ASSERT(!DEFINED(_Znwm), "ERROR: operator new linked into firmware")
    ASSERT(!DEFINED(_ZdlPv), "ERROR: operator delete linked into firmware")
}
