# Memory map (host simulation)

Status: host-sim linker layout only. No silicon memory map is claimed here.

Addresses are those of `linker/host_sim.ld`. The MMIO register window is not
reproduced in this document: `pqforge_hal/register_schema.toml` owns it and
`include/pqwf/abi/pqforge_hal_regs.hpp` mirrors the generated header.

## Linker regions

| Region | Origin | Length | Contents |
| --- | --- | ---: | --- |
| ROM | `0x10000000` | 64 KiB | `.text`, `.rodata` |
| RAM | `0x20000000` | 192 KiB | `.data`, `.bss`, `.stack` |
| CSP | `0x20040000` | 16 KiB | `.csp_ram` (critical security parameters) |
| CANARY | `0x20044000` | 4 KiB | `.canary` guard page |

The command-session key vault links its secret storage (14,688 bytes,
`KeyVault::kStorageBytes`) into `.csp_ram`; the vault metadata and the key
service's public-key copies are not secret and stay in ordinary RAM. Measured
on the RV32 image: `g_vault_storage` at `_scsp`, `_csp_content_end = _scsp +
0x3960`, `_ecsp = _scsp + 0x4000`; the public-key table is in `.data`.

## Stack

The stack budget is a per-platform property with a 64 KiB floor
([ADR 0008](adr/0008-per-platform-stack-budget.md)). The single table is
`config/stack_budgets.txt`; every consumer (C++ `pqfw::kStackBudgetBytes`, the
Rust shim guard, the linker scripts and the static checker) reads it from
there.

| Platform | Declared budget | Linker reservation |
| --- | ---: | --- |
| `host_sim` | 131,072 B (128 KiB) | `linker/host_sim.ld`: `_stack_size = 0x20000` |
| `qemu_riscv32` | 65,536 B (64 KiB floor) | `linker/qemu_riscv32.ld`: `_stack_budget = 0x10000` |
| `qemu_riscv64` | 65,536 B (64 KiB floor) | `linker/qemu_riscv64.ld`: `_stack_budget = 0x10000` |
| `qemu_arm_mps2` | 65,536 B (64 KiB floor) | `linker/qemu_arm_mps2.ld`: `_stack_size = 0x10000` |
| Product RV32/RV64 (part TBD) | 65,536 B floor | default (`PQFW_STACK_PLATFORM` unset) |

- The floor is `pqfw::kStackBudgetFloorBytes` = 65,536 B and no platform may
  declare less.
- Each linker script reserves exactly its declared value and asserts both
  equality and full realization (`SIZEOF(.stack) == _stack_size`). The RV32
  and RV64 scripts add a 4 KiB no-access guard page below the stack, so an
  underflow leaves the stack region before it can reach the CSP reservation;
  the canary page stays above the stack for an upward overrun. The RV32 PMP
  maps both guard pages no-access.
- The stack measurement images keep a 512 KiB instrumentation stack
  (`_stack_measure_size = 0x80000`); that is not a platform budget.
- `host_sim` RAM is 192 KiB: 128 KiB of stack plus `.data`/`.bss` fits with
  64 KiB free.
- `scripts/check_stack_budget.py` runs per platform against the declared
  budget. It parses `-fstack-usage` records, rebuilds the call graph from the
  ELF (x86-64, RISC-V and ARM Thumb), reconstructs Rust frames from RISC-V
  prologues when no `.su` record exists, and fails if the worst static path
  exceeds the budget. It is a static approximation, not a proof.

## Heap

There is no heap region. The linker script discards `.heap*` and `.malloc*`
and asserts `!DEFINED(malloc)`, `!DEFINED(_Znwm)`, `!DEFINED(_ZdlPv)`.
`scripts/check_no_heap.py` additionally scans the ELF symbols and sections.

## Static BSS workspaces (no heap)

The stack-heavy PQCore operations use caller-owned workspace types rather than
large stack frames or heap allocation. On the RV32/RV64 shim,
`rust/pqcore_rv32_shim/src/workspace.rs` owns one static BSS union `SCRATCH`
(largest variant **266,240 B = 0x41000**) and a single fail-closed RAII lease
guarded by an `AtomicBool`. The union fields cover SLH-DSA signing, ML-DSA
keygen/sign/verify, FN-DSA sign/keygen (`KeygenWorkspace` holds the NTRU solver
scratch), HQC keygen/encaps/decaps, and ML-KEM
keygen/encaps/decaps (`MlKemKeygenWorkspace`, `MlKemEncapsWorkspace`,
`MlKemDecapsWorkspace`). A lease is refused with `PQCORE_INTERNAL` /
`DETAIL_WORKSPACE_BUSY` (`0x53435231`, "SCR1") if another operation holds it;
the workspace is volatile-zeroized when acquired and again on drop, on every
exit path. The union is never type-punned and every field is plain
integer/byte arrays. All lifetimes are static, so the whole workspace region is
in `.bss` in the same PMP-protected RW non-executable data segment as the rest
of the image.

The RV32 image also links the C++ self-exercise scratch
`crypto_self_exercise.cpp:g_scratch` (**112,496 B**), a separate static BSS
object used by host/self-test drivers. Measured ELF layout on the 2026-12-30
builds:

| Section | RV32 | RV64 |
| --- | ---: | ---: |
| `.text` | 1,002,152 | 1,013,904 |
| `.rodata` | 88,160 | (in text) |
| `.data` | 71,832 | 464 |
| `.bss` (incl. `SCRATCH` and `g_scratch`) | 379,256 | 379,040 |
| `.csp_ram` | 16,384 | 0 |
| `.stack_guard` | 4,096 | 4,096 |
| `.stack` | 65,536 | 65,536 |
| `.canary` | 4,096 | 0 |

The `.bss` total is dominated by `SCRATCH` (266,240 B) and
`g_scratch` (112,496 B), not by the stack; this is the RAM trade-off of the
static workspace design. `SCRATCH` lives below the `.stack_guard` page, the
stack sits above the guard, and `.canary` is above the stack on RV32. There
is still no heap and no allocator symbol in any image.

## MMIO window

The 64 KiB accelerator window at `0x30000000` is defined by the generated
pqforge_hal schema (six 4 KiB windows, rings, mailbox payload, instruction
RAM, shared I/O, key vault, reserved/OTP). The firmware asserts:

- accelerator window bytes equal the firmware's 64 KiB configuration;
- H2D ring = 64 x 32-byte descriptors, D2H ring = 64 x 16-byte completions;
- OTP/eFuse never overlaps the mailbox window;
- the key vault precedes the reserved window.

No offset is duplicated from the schema; they are all aliases of the generated
header, and `scripts/sync-pqforge-hal-regs.sh --check` detects drift.

## Security lifecycle registers (ABI 1, additive)

`register_schema.toml` now also defines the previously reserved security and
ring-notification words. Absolute offsets:

| Register | Offset | Access | Meaning |
| --- | --- | --- | --- |
| `CSR.TAMPER_STATUS` | `0x30000024` | W1C | latched tamper sources; write one to clear |
| `CSR.ZEROIZE_TRIGGER` | `0x30000028` | WO | magic `0xDEAD55AA` starts zeroize |
| `CSR.WATCHDOG_KICK` | `0x3000002C` | WO | alternating sequence inside the open window |
| `CSR.FAULT_INJECT_DIAG` | `0x30000030` | RW | non-production only; refused when production-locked |
| `CSR.H2D_HEAD_DOORBELL` | `0x30000034` | RW | host publishes, device consumes |
| `CSR.H2D_TAIL_DOORBELL` | `0x30000038` | RW | device publishes, host consumes |
| `MAILBOX.D2H_HEAD_DOORBELL` | `0x30001C00` | RW | device publishes, host consumes |
| `MAILBOX.D2H_TAIL_DOORBELL` | `0x30001C04` | RW | host publishes, device consumes |

**ABI decision: additive within ABI 1, no major bump.** Every pre-existing
register offset, window size, ring geometry, and block size is unchanged; the
new registers occupy words that were reserved. `CSR.VERSION` still reports
hardware ID `0x5046` and ABI 1. A consumer built against the old header keeps
working; a consumer that wants the new facilities must rebuild against the new
header. The access semantics (W1C, write-only magic, windowed kick,
production lock, generation-tracked doorbells) are enforced by
`bsp/sim_host/sim_mmio.cpp` and tested in `tests/unit/test_mmio.cpp`.
