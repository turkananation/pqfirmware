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

*(Superseded 2026-12-23: the current whole RV32 boot is 46,612 B (`0xB614`)
in the normal image and 48,244 B (`0xBC74`) in the measurement image. The
46,228 B PQCore figure is its ML-DSA-87 verify measurement
(`pqcore/docs/RESULTS.md:35,71`); the firmware shim closure measures
ML-DSA-65 verify at 45,284 B and ML-DSA-87 verify at 47,236 B on RV32.
`docs/ALGORITHM_DEMONSTRATION.md` records the current numbers.)*

## Decision

The normative worst-case stack budget is **65,536 bytes (64 KiB)** per
supported operation as a floor; ADR 0008 makes the declared budget a
per-platform property. The floor is the constant `pqfw::kStackBudgetBytes`
(`include/pqfw/config.hpp`), and it is enforced in three places:

1. Every linker script reserves the floor and asserts that it was realized.
   `linker/host_sim.ld` and `linker/qemu_arm_mps2.ld` set
   `_stack_size = 0x10000` and assert equality; `linker/qemu_riscv32.ld` and
   `linker/qemu_riscv64.ld` set `_stack_budget = 0x10000`, allow a larger
   instrumentation stack in measurement builds (`_stack_measure_size`, 512 KiB
   in `linker/qemu_riscv32_measure.ld` / `qemu_riscv64_measure.ld`) and assert
   `_stack_size >= _stack_budget` plus `SIZEOF(.stack) == _stack_size`.
   ADR 0008 makes the budget per platform with this 64 KiB floor.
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
