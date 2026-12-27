ENTRY(_start)
_stack_size = 0x10000; /* 64 KiB floor */

MEMORY
{
    RAM (rwx) : ORIGIN = 0x40080000, LENGTH = 128M
}

SECTIONS
{
    .text : ALIGN(4096)
    {
        _stext = .;
        KEEP(*(.text.boot))
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(8);
        _etext = .;
    } > RAM

    .data : ALIGN(8)
    {
        _sdata = .;
        *(.data .data.*)
        . = ALIGN(8);
        _edata = .;
    } > RAM

    .bss (NOLOAD) : ALIGN(8)
    {
        _sbss = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        _ebss = .;
    } > RAM

    .csp_ram (NOLOAD) : ALIGN(8)
    {
        _scsp = .;
        *(.csp_ram .csp_ram.*)
        . = ALIGN(8);
        _ecsp = .;
    } > RAM

    .stack (NOLOAD) : ALIGN(16)
    {
        _sstack = .;
        . = . + _stack_size;
        . = ALIGN(16);
        _estack = .;
    } > RAM

    .canary (NOLOAD) : ALIGN(8)
    {
        _scanary_start = .;
        KEEP(*(.canary))
        . = ALIGN(8);
        _scanary_end = .;
    } > RAM

    /DISCARD/ :
    {
        *(.heap*)
        *(.malloc*)
        *(.init_array*)
        *(.fini_array*)
        *(.eh_frame*)
        *(.comment)
    }

    ASSERT(SIZEOF(.csp_ram) <= 16K, "ERROR: CSP RAM exceeds 16 KiB")
    ASSERT(_estack <= _scanary_start, "ERROR: stack infringes canary")
    ASSERT(_stack_size >= 0x10000, "ERROR: stack below 64 KiB floor")
    ASSERT(SIZEOF(.stack) == _stack_size, "ERROR: stack reservation not realized")
}
