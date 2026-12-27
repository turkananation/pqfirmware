ENTRY(Reset_Handler)
_stack_size = 0x80000; /* 512 KiB, instrumentation only */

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

    .csp_ram (NOLOAD) : ALIGN(4)
    {
        _scsp = .;
        *(.csp_ram .csp_ram.*)
        . = ALIGN(4);
        _ecsp = .;
    } > RAM

    .stack (NOLOAD) : ALIGN(8)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(8);
        _estack = .;
    } > RAM

    .canary (NOLOAD) : ALIGN(4)
    {
        _scanary_start = .;
        KEEP(*(.canary))
        . = ALIGN(4);
        _scanary_end = .;
    } > RAM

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
    ASSERT(SIZEOF(.stack) == _stack_size,
           "ERROR: stack reservation was not fully realized")
    ASSERT(!DEFINED(malloc), "ERROR: heap allocator linked into firmware")
    ASSERT(!DEFINED(_Znwm), "ERROR: operator new linked into firmware")
    ASSERT(!DEFINED(_ZdlPv), "ERROR: operator delete linked into firmware")
}
