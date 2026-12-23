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

- Normative budget: **65,536 bytes (64 KiB)** per the owner-locked roadmap.
- The linker script defines `_stack_size = 0x10000`, places `.stack` in RAM,
  and asserts that the reservation is fully realized and that `_estack` does
  not reach the canary page.
- `scripts/check_stack_budget.py` parses `-fstack-usage` records, rebuilds the
  call graph from the ELF, and fails if the worst static path exceeds the
  budget. It is a static approximation, not a proof.

## Heap

There is no heap region. The linker script discards `.heap*` and `.malloc*`
and asserts `!DEFINED(malloc)`, `!DEFINED(_Znwm)`, `!DEFINED(_ZdlPv)`.
`scripts/check_no_heap.py` additionally scans the ELF symbols and sections.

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
