# ADR 0008: The stack budget is a per-platform property; 64 KiB is the floor

- Status: accepted (owner decision, 2026-12-23); the platform table is
  completed as measurements land (pending rows are marked, never guessed)
- Amends: [ADR 0002](0002-64kib-stack-budget.md) (the 64 KiB floor and its
  three enforcement mechanisms remain in force)
- Owners: repository owner

## Context

ADR 0002 locked a single normative 64 KiB stack budget for every supported
operation, enforced by the linker reservation, `scripts/check_stack_budget.py`
and compile-time asserts. That was correct while every bound operation fit.

The original 2026-12-23 measurements showed operations whose stack need
exceeded 64 KiB on the x86-64 host and on RV32 (for example ML-DSA-87 keygen
at 228,040 B host and FN-DSA-1024 keygen at 296,068 B RV32). Those were the
pre-refactor figures and are superseded by the 2026-12-27 workspace/stack
reductions. Current measurements (`docs/ALGORITHM_DEMONSTRATION.md` §10.4,
`scripts/ci/stack_budget.json`):

- Host: 44 measured rows, worst ML-DSA-87 keygen 291,304 B (x86-64 indicator
  only; `host_sim` has `enforce_budget: false`).
- RV32: 123 measured operations all within 64 KiB, worst HQC-256 encaps
  39,844 B; normal whole boot 45,844 B (`0xB314`).
- RV64: 119 measured operations all within 64 KiB, worst HQC-256 encaps
  40,312 B; normal whole boot 43,160 B (`0xA898`).
- ARM MPS2 and AArch64 virt: 117 measured operations each, worst 39,892 B /
  40,344 B (HQC-256 encaps), all within 64 KiB.

Per-op RV32/RV64 numbers for every algorithm are recorded in
`docs/ALGORITHM_DEMONSTRATION.md` §10.4.

Host numbers are not target numbers, and a measurement is not a budget
(ADR 0002). But the direction is unambiguous: with one global constant, the
project must either exclude those operations on every platform, or reserve
the worst operation's stack on every platform - including parts whose whole
SRAM is smaller than that reservation. Stack need is a property of the
operation *and the platform*, not of the codebase.

## Decision

1. **One declared budget per platform.** Every supported platform declares
   exactly one stack budget in the table in `docs/MEMORY_MAP.md`. The
   declared budget bounds the stack of every operation enabled on that
   platform.
2. **Floor: 65,536 B (64 KiB).** No platform may declare less. Secure
   boot and signature verification must fit the floor on every platform.
3. **A larger declaration requires a documented RAM map.** Total SRAM,
   the CSP region (16 KiB, separate from the stack), `.data`/`.bss`, NVM and
   journal buffers, and the stack reservation must sum to no more than the
   part's SRAM, with a stated margin. QEMU may declare what it likes; a
   physical part needs its datasheet number.
4. **Enforcement is per platform, with the same three mechanisms.**
   The linker script reserves exactly the declared budget and asserts both
   that the reservation equals the budget and that it was fully realized;
   `scripts/check_stack_budget.py` runs per platform configuration against
   the linked ELF; compile-time asserts use the platform constant. The
   floor is a single constant (`pqfw::kStackBudgetFloorBytes`).
5. **Over-budget operations are refused, with evidence.** An operation
   whose measured stack exceeds the platform's declared budget returns a
   typed error on that platform and is recorded as over budget with the
   measured number. It is never enabled on an unmeasured assumption, and a
   budget is never raised for one operation without the RAM evidence of
   decision 3.

## Platform table (docs/MEMORY_MAP.md is authoritative)

The declared values are the rows of `config/stack_budgets.txt`; every linker
script reserves exactly its row and the Rust shim guard reads the same table.

| Platform | Declared budget | Measured worst case | Evidence |
| --- | ---: | ---: | --- |
| `qemu_riscv32` | 65,536 B (64 KiB floor) | 123 measured ops, max 39,844 B (HQC-256 encaps); normal whole boot 45,844 B (`0xB314`) of 64 KiB | `run-firmware-riscv32`, `run-firmware-riscv32-measure`, `make -f Makefile.pqfw check-stack` |
| `qemu_riscv64` | 65,536 B (64 KiB floor) | 119 measured ops, max 40,312 B (HQC-256 encaps); normal whole boot 43,160 B (`0xA898`) of 64 KiB | `run-firmware-riscv64`, `run-firmware-riscv64-measure`, `make -f Makefile.pqfw check-stack` |
| `qemu_arm_mps2` | 65,536 B (64 KiB floor) | 117 measured ops, max 39,892 B (HQC-256 encaps), `expected_over_budget: []` | `scripts/ci/stack_budget.json`, `run-firmware-arm-cortexm3` |
| `qemu_aarch64_virt` | 65,536 B (64 KiB floor) | 117 measured ops, max 40,344 B (HQC-256 encaps), `expected_over_budget: []` | `scripts/ci/stack_budget.json`, `run-firmware-aarch64` |
| `host_sim` (x86-64) | 131,072 B (128 KiB), `enforce_budget: false` | 44 measured rows on the harness's 2 MiB mmap stack; max ML-DSA-87 keygen 291,304 B (x86-64 indicator only) | `measure-pqcore`, `docs/ALGORITHM_DEMONSTRATION.md`, `docs/plans/STACK_BUDGET.md` §8.3 |
| Product RV32/RV64 (part TBD) | 65,536 B floor | no datasheet, so no raise is allowed (decision 3); every measured shim operation fits the floor, so no raise is needed | `docs/plans/STACK_BUDGET.md` §8.3 |

Update (2026-12-27, re-verified 2026-12-30): the FN-DSA keygen workspace
(`KeygenWorkspace`, holding the NTRU solver scratch) and ML-KEM
keygen/encaps/decaps workspaces (`MlKemKeygenWorkspace`,
`MlKemEncapsWorkspace`, `MlKemDecapsWorkspace`) are caller-owned and leased
from static BSS in the RV shim (no heap, fail-closed leases, zeroized on
release). Real qemu builds measure FN-DSA-512/1024 keygen at 20,356/28,148 B
(RV32) and 20,928/28,720 B (RV64); FN-DSA-1024 sign is 29,180/26,168 B. All
123 RV32 and 119 RV64 operations fit within 64 KiB, as do the 117 ARM/AArch64
operations. The temporary 320 KiB qemu bring-up budgets were lowered back to
the 64 KiB floor; `expected_over_budget` is empty on every enforced platform.

## Consequences

- ADR 0002's *floor* and its three enforcement mechanisms stay; its *single
  global constant* is replaced by a platform constant with a 64 KiB floor.
- `kStackBudgetBytes` remains the floor name for existing users; the
  platform value is generated per build configuration.
- The static checker's per-platform output is recorded in CI, so an
  operation growing past a platform's budget fails that platform's build.
- Raising any platform's budget is an owner decision with the RAM evidence
  attached; lowering below the floor is impossible by construction.
- The accelerator datapath remains the preferred way to run large
  operations on constrained platforms - a bigger budget is not a substitute
  for it.

## Alternatives

- **One global budget raised to ~256 KiB.** Rejected: it forces every
  constrained part to reserve RAM it does not have, and it does not scale to
  the next algorithm.
- **Keep 64 KiB everywhere and leave the large operations host-only.**
  Rejected by the owner on 2026-12-23.
- **Per-algorithm budgets.** Still rejected (ADR 0002): the axis is the
  platform, not the algorithm.

## Open items

- All platform rows are declared (see the table above and
  `docs/MEMORY_MAP.md`); no row is pending. The qemu declarations are
  re-measured when the operation matrix changes.
- The secure-element part's bus/address decision does not change this ADR,
  but the SE does not count toward the stack budget.
