.section .text.boot, "ax"
.global _start
_start:
    larl %r15, _estack
    larl %r2, _sbss
    larl %r3, _ebss
1:  clgr %r2, %r3
    jhe 2f
    xc 0(8,%r2), 0(%r2)
    la %r2, 8(%r2)
    j 1b
2:
    brasl %r14, pqfw_boot_main
    /* diag 308 reset -> exit */
    larl %r1, .Lreset
    diag %r0, %r1, 0x308
3:  j 3b
.align 8
.Lreset:
    .long 0x00000002
    .long 0x00000000
