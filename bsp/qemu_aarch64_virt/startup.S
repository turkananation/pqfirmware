.section .text.boot, "ax"
.global _start
_start:
    ldr x0, =_estack
    mov sp, x0
    /* zero bss */
    ldr x0, =_sbss
    ldr x1, =_ebss
1:  cmp x0, x1
    b.hs 2f
    str xzr, [x0], #8
    b 1b
2:
    bl pqfw_boot_main
    /* exit: PSCI/system off via semihosting not used; use psci hvc */
    mov x1, x0
    ldr x0, =0x84000008 /* PSCI SYSTEM_OFF */
    hvc #0
3:  wfe
    b 3b
