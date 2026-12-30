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
worst case is at most 40 KiB. The 2026-12-23 pre-refactor figures (whole RV32
boot 48,244 B measurement / 46,612 B normal, ML-DSA-87 verify 47,236 B) are
superseded by the 2026-12-27 workspace/stack reductions. Current measurements
(`docs/ALGORITHM_DEMONSTRATION.md`, `scripts/ci/stack_budget.json`,
re-verified 2026-12-30):

- Normal whole RV32 boot: **45,844 B (`0xB314`)** of 65,536 B (19,692 B
  headroom); normal whole RV64 boot: **43,160 B (`0xA898`)** (22,376 B
  headroom).
- RV32 / RV64 ML-DSA-65 verify: **15,380 B / 15,704 B**; ML-DSA-87 verify:
  **16,276 B / 16,520 B**.
- The largest measured qemu operation is HQC-256 encaps at **39,844 B** (RV32)
  / **40,312 B** (RV64); every one of the 123 RV32 and 119 RV64 operations
  fits the 64 KiB floor. FN-DSA-1024 keygen is 28,148 / 28,720 B and
  ML-KEM-1024 keygen is 14,836 / 15,080 B.

## Decision

The normative worst-case stack budget is **65,536 bytes (64 KiB)** per
supported operation as a floor; ADR 0008 makes the declared budget a
per-platform property. The floor is the constant
`pqfw::kStackBudgetFloorBytes` (`include/pqfw/config.hpp`), and it is
enforced in three places:

1. Every linker script reserves its platform's declared budget (the rows of
   `config/stack_budgets.txt`) and asserts both equality with that declaration
   and that it was realized (`SIZEOF(.stack) == _stack_size`). The 64 KiB
   floor is asserted separately in every script. Measurement builds may use a
   larger instrumentation stack (`_stack_measure_size`, 512 KiB in
   `linker/qemu_riscv32_measure.ld` / `qemu_riscv64_measure.ld`), which is not
   a budget. ADR 0008 makes the budget per platform with this 64 KiB floor.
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
