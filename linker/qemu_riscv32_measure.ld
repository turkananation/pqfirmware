/* Instrumentation-only variant of qemu_riscv32.ld for the stack measurement
 * image.
 *
 * The declared platform budget (_stack_budget, 320 KiB for qemu_riscv32,
 * ADR 0008) is unchanged and still asserted by the base script. The
 * measurement stack stays at 512 KiB so that an operation whose real need is
 * above the budget can be measured once instead of overflowing
 * (docs/plans/STACK_BUDGET.md). Product images are always linked with
 * qemu_riscv32.ld, and every shim entry point refuses at runtime when its
 * known need does not fit the declared budget.
 */
_stack_measure_size = 0x80000; /* 512 KiB, instrumentation only */
_ram_measure_length = 2M;      /* room for code + measurement stack */
INCLUDE linker/qemu_riscv32.ld
