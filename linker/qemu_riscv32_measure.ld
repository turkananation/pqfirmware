/* Instrumentation-only variant of qemu_riscv32.ld for the stack measurement
 * image.
 *
 * The locked normative budget (_stack_budget, 64 KiB) is unchanged and still
 * asserted by the base script. The measurement stack is enlarged so that an
 * operation whose real need is above the budget can be measured once instead
 * of overflowing. Product images are always linked with qemu_riscv32.ld, and
 * every shim entry point refuses at runtime when its known need does not fit
 * the 64 KiB budget.
 */
_stack_measure_size = 0x80000; /* 512 KiB, instrumentation only */
_ram_measure_length = 2M;      /* room for code + measurement stack */
INCLUDE linker/qemu_riscv32.ld
