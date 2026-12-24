/* Bare-metal linker script for qemu-system-arm `mps2-an385` (Cortex-M3).
 *
 * MPS2 AN385 memory map used here:
 *   FLASH  0x0000_0000  ZBT SSRAM1, 4 MiB (vector table, code, rodata)
 *   RAM    0x2000_0000  ZBT SSRAM2/3, 4 MiB (data, bss, stack)
 *
 * The vector table must be the first thing in FLASH: Cortex-M reset reads the
 * initial SP and reset PC from its first two words. .data is loaded into RAM
 * by the ELF loader (LMA == VMA on qemu) and also copied by startup from its
 * FLASH load address, so a different load address keeps working.
 *
 * CSP and canary regions are kept for parity with linker/host_sim.ld; on
 * qemu there is no MPU protection for them. No heap exists.
 */

ENTRY(Reset_Handler)

_stack_size = 0x10000; /* 64 KiB floor: qemu_arm_mps2 declaration (ADR 0008) */

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 4M
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 4M
}

SECTIONS
{
    .vectors : ALIGN(4)
    {
        KEEP(*(.vectors))
        . = ALIGN(4);
    } > FLASH

    .text : ALIGN(4)
    {
        _stext = .;
        KEEP(*(.text.reset))
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(4);
        _etext = .;
    } > FLASH

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4)
    {
        _sbss = .;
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

    /* 64 KiB platform stack (the floor; Cortex-M3 MPU maps it as one
     * power-of-two region), growing down from _estack. */
    .stack (NOLOAD) : ALIGN(8)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(8);
        _estack = .;
    } > RAM

    /* Canary reservation above the stack. Without an MPU it is only a
     * reservation read by software. */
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
    ASSERT(_stack_size >= 0x10000,
           "ERROR: stack reservation is below the locked 64 KiB floor")
    ASSERT(_stack_size == 0x10000,
           "ERROR: qemu_arm_mps2 declares the 64 KiB floor (ADR 0008)")
    ASSERT(SIZEOF(.stack) == _stack_size,
           "ERROR: stack reservation was not fully realized")
    ASSERT(!DEFINED(malloc), "ERROR: heap allocator linked into firmware")
    ASSERT(!DEFINED(_Znwm), "ERROR: operator new linked into firmware")
    ASSERT(!DEFINED(_ZdlPv), "ERROR: operator delete linked into firmware")
}
