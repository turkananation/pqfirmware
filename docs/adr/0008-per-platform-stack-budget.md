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

New measurements (`docs/ALGORITHM_DEMONSTRATION.md`, 2026-12-23) show
approved software operations whose stack need exceeds 64 KiB on the x86-64
host:

| Operation | Measured stack (x86-64 host) | Of 65,536 B |
| --- | ---: | ---: |
| ML-DSA-87 keygen | 228,040 B | 348% |
| SLH-DSA-128f sign | 124,008 B | 189% |
| ML-DSA-87 verify | 48,392 B | 74% |
| ML-KEM-1024 keygen | 45,896 B | 70% |

RV32 has its own numbers, measured separately: ML-DSA-65 verify 45,284 B,
ML-DSA-87 verify 47,236 B and the whole boot 48,244 B (`0xBC74`, measurement
build) / 46,612 B (`0xB614`, normal build) - about 29% of the budget in
headroom on the normal image. RV64's whole boot is 46,776 B (`0xB6B8`) after
the shim closure. Per-op RV32/RV64
numbers for the remaining algorithms are recorded in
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

| Platform | Declared budget | Measured worst case | Evidence |
| --- | ---: | ---: | --- |
| `qemu_riscv32` | 65,536 B | whole boot 46,612 B (normal) / 48,244 B (measurement); ML-DSA-65 verify 45,284 B; ML-DSA-87 verify 47,236 B | `run-firmware-riscv32` |
| `qemu_riscv64` | 65,536 B | whole boot 46,776 B | `run-firmware-riscv64` |
| `qemu_arm_mps2` | 65,536 B | boot verified; exact figures in `docs/PLATFORMS.md` | ARM boot run |
| `host_sim` (x86-64) | 65,536 B today; may be raised to the measured worst op plus margin | ML-DSA-87 keygen 228,040 B (over today) | `docs/ALGORITHM_DEMONSTRATION.md` |
| RV32/RV64 shim closure (FN-DSA, HQC, ML-KEM, ML-DSA, SLH-DSA) | 65,536 B (over-budget operations refused) | per-operation figures in `docs/ALGORITHM_DEMONSTRATION.md` §10.4 | `run-firmware-riscv32-measure`, `run-firmware-riscv64-measure` |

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

- The declared value for `host_sim` is still pending. The per-op RV32/RV64
  numbers for FN-DSA, HQC, ML-KEM, ML-DSA and SLH-DSA are now recorded in
  `docs/ALGORITHM_DEMONSTRATION.md` §10.4.
- The secure-element part's bus/address decision does not change this ADR,
  but the SE does not count toward the stack budget.
