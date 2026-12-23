# ADR 0002: The normative stack budget is 64 KiB

- Status: accepted (owner-locked in `docs/ROADMAP.md`, decision 1); the
  floor and enforcement remain, the single global constant is amended by
  [ADR 0008](0008-per-platform-stack-budget.md) (2026-12-23)
- Date: the roadmap records the plan as of 2026-12-22
- Owners: repository owner

## Context

An earlier architecture sketch reserved 40 KiB for the stack.
`docs/ARCHITECTURE.md` section 5 records that discrepancy: the sketch shows
40 KiB, while the owner-locked roadmap decision is 64 KiB, and the tree
implements 64 KiB.

Measured values are not budgets. The roadmap records that ML-KEM's measured
worst case is at most 40 KiB, and `docs/POST_BOOT_IMPLEMENTATION.md` records
19,336 bytes (`0x4B88`) of high-water for the whole RV32 boot with LMS and HSS
verification. ML-DSA-65 on RV32 was measured at 119,060 bytes
(`0x1D114`) and re-measured at 117,892 bytes (`0x1CC84`) before PQCore reduced
its own RV32 high-water; the current BSP and shim comments report 46,228 bytes
after that reduction. Those PQCore-side numbers are reported in comments, not
re-measured by this repository.

## Decision

The normative worst-case stack budget is **65,536 bytes (64 KiB)** per
supported operation. It is a single constant, `pqfw::kStackBudgetBytes`
(`include/pqfw/config.hpp`), and it is enforced in three places:

1. Every linker script sets `_stack_size = 0x10000` and asserts both that the
   reservation equals the budget and that it was fully realized
   (`linker/host_sim.ld`, `linker/qemu_riscv32.ld`, `linker/qemu_riscv64.ld`,
   `linker/qemu_arm_mps2.ld`).
2. `scripts/check_stack_budget.py` parses `-fstack-usage` records, rebuilds the
   call graph from the linked ELF and fails if the worst static path exceeds
   the budget.
3. `pqfw::static_asserts.hpp` asserts the constant at compile time.

## Consequences

- 40 KiB is a measurement, never the budget (`docs/ROADMAP.md`, decision 1).
- An algorithm that does not fit 64 KiB cannot be bound on a target. The
  ML-DSA-65 history above is the concrete example: it was excluded from RV32
  while it measured above the budget and is bound again now that PQCore's
  reported high-water fits.
- The check is a static approximation, not a proof of worst-case depth: it
  reserves extra bytes for indirect calls and external functions, and reports
  functions with dynamic frames (`scripts/check_stack_budget.py` docstring).
- A new platform must keep the same reservation and assertions; see
  `docs/PORTING.md`.

## Alternatives

- **Keep 40 KiB from the architecture sketch.** Rejected by the owner-locked
  decision 1 (`docs/ROADMAP.md`).
- **Per-algorithm budgets.** Rejected by the same decision: one normative
  budget applies to every supported operation.
- **Heap or a larger stack region.** There is no heap region at all; the
  linker scripts discard heap sections and assert that no allocator symbol is
  defined (`docs/MEMORY_MAP.md`).

## Sources

`docs/ROADMAP.md` decision 1; `docs/MEMORY_MAP.md`; `include/pqfw/config.hpp`;
`include/pqfw/core/static_asserts.hpp`; the four linker scripts;
`scripts/check_stack_budget.py`; `docs/POST_BOOT_IMPLEMENTATION.md` item 1;
`docs/CAPABILITIES.md`.
