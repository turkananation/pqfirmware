# ADR 0006: Stateful Signature Engine and accelerator

## Status

Accepted by the owner on 2026-12-23 (locked decision 15, plus 1 and 5). The
register schema, firmware HAL and PQCore kernel contracts exist; the SSE block
and the cryptographic datapath do not. No hardware has been tested; no FIPS,
CC, EUCC or MISRA compliance is claimed.

## Locked decisions (2026-12-23)

| Locked decision | Consequence |
| --- | --- |
| The whole SSE register block is approved, including SSE-owned journal DMA, BDS state and descriptor opcodes 0x0100-0x0130 (15) | The SSE holds the most sensitive state; FI countermeasures and access control are mandatory |
| Floor: OTP AND counter, max; counter never cleared by zeroize reset (1) | The counter is held by a tamper-resistant secure element *(R2-11)* |
| BDS `k = 4` default (5) | `STS_PARAMS` field value 4; retained nodes 11 |

This closes the old approval items: SSE register block, journal DMA ownership,
BDS state ownership, counter domain, BDS default and the opcode range.

Round 2 (2026-12-23), `R2-n`:

| Id | Locked decision | Consequence for this ADR |
| ---: | --- | --- |
| R2-1 | One shared arena with per-key quotas and wear accounting | Directory and quota logic in the SSE/NVM path |
| R2-2 | Keep 8 KiB `SimNvm`, add a page/wear decorator | Tests cover pages/erase cycles/atomic writes without a new model |
| R2-6 | External node store: firmware HAL driver first, SSE DMA later | The SSE node-DMA engine is deferred; the journal DMA stays |
| R2-8 | Full SSE FI evaluation before production keys | A hard gate; silicon glitch/laser evaluation cannot run here |
| R2-11 | Counter in a tamper-resistant secure element | `STS_COUNTER` mirrors the SE; the AON domain loses the counter |
| R2-15 | Vault zeroize: one strobe, per-slot readback, latch on failure | Zeroize verification is part of the SSE/vault contract |

## Context

Two different kinds of work must move into hardware:

1. **State protection.** Reserve-before-sign, the monotonic floor, the key
   slots, the MAC and the index comparator cannot be protected from software
   faults or rollback by software alone. The requirement sketches a Stateful
   Signature Engine with a monotonic counter, journal DMA, auth-path cache,
   key slots, a WOTS/LMS hash engine and tamper/FI guards
   (`FIRMWARE_REQUIREMENTS.md:231-255`). The firmware already models the
   comparator redundantly with CFI chaining
   (`src/boot/journal_handoff.cpp:28-78`) but on the CPU.
2. **Bulk hashing.** Tree generation and WOTS chains are millions of hashes:
   `2^20` leaves × ~1,071 hashes ≈ 1.1e9 hashes for one `h=20` XMSS tree
   (`docs/plans/STATEFUL_TREE_STORAGE.md` §7.2, arithmetic). The kernel
   inventory is already specified: Keccak-f[1600], sponge, NTT/INTT, pointwise
   multiply, SHA-256/512 compression (`pqcore/docs/hw/KERNEL_SPEC.md:7-20`).

The MMIO contract is owned by `pqforge_hal/register_schema.toml`; firmware
vendors the generated header and never retypes an offset
(`docs/MEMORY_MAP.md:34-46`; `docs/ARCHITECTURE.md:62-64`). The existing CSR
stub RTL has no datapath (`pqcore/hw/rtl/pqforge_csr.sv:11-13`), and the
Verilator co-simulation covers only the 4 KiB CSR window
(`docs/RTL_COSIM_AND_ACCELERATION.md:141-143`).

The 64 KiB window has no free 4 KiB for a new window: six windows fill it
exactly (`register_schema.toml:30-76`).

## Decision

1. Add the **Stateful Signature Engine** as a block inside the existing CSR
   window, using reserved words at `0x040-0x0E4` (`0x0E8-0x0F4` stays
   reserved) and never moving an existing
   offset (`docs/plans/HARDWARE_INTEGRATION.md` §3).
2. The SSE owns: the monotonic counter interface, key-slot access, the
   HMAC-SHA-256 engine, journal DMA, the auth-path cache and BDS state, the
   redundant FI-guarded index comparator and the zeroize/tamper path.
3. Firmware keeps **policy**: record encoding, recovery decisions, HSS index
   vector, traversal scheduling and the reserve/commit/abort protocol.
4. Add the **Keccak/sponge, SHA-256 and NTT/INTT datapaths** behind the same
   schema, bound to PQCore's `KernelAccelerator` traits and to firmware's
   `IKernelAccelerator`.
5. Keep ABI 1: new registers occupy reserved words; `CSR.VERSION` still
   reports `0x5046` and ABI 1; old consumers keep working, new ones rebuild
   (`docs/MEMORY_MAP.md:64-71`).

## Consequences

Positive:

- The state-critical comparison and floor leave the CPU, where a single fault
  can sign a stale leaf (`FIRMWARE_REQUIREMENTS.md:251-255`).
- One register contract serves HAL, firmware, RTL, simulation and PQVerify
  (`pqcore/docs/planning/HARDWARE_ENABLEMENT.md:36-60`).
- The same RTL maps to FPGA and ASIC; only the backend changes
  (`FIRMWARE_REQUIREMENTS.md:329-371`).
- The firmware can be tested against a behavioural SSE model before any RTL
  exists, because `IMmio` is an interface (`include/pqfw/hal/i_mmio.hpp:15-35`).

Negative:

- Every new register must be regenerated and drift-checked in three
  repositories; a schema mistake breaks all of them.
- **The SSE is now the single highest-value fault target:** it holds DMA, key
  slots, the MAC, BDS state, the counter interface and the comparator. A fault
  anywhere in it is a signing-key fault. Full FI evaluation is a locked gate
  *(R2-8)* - analysis, simulation, then silicon glitch/laser where available -
  so production keys are blocked until the silicon part is done; the
  redundancy budget (area) and access-control matrix are still undefined.
- A bus-mastering SSE needs hardware range checks so a compromised descriptor
  ring cannot aim it at the key vault or the boot image. Node-store DMA is
  deferred *(R2-6)*, which reduces the near-term surface.
- The secure element *(R2-11)* is an external dependency for the counter: a
  bus, an authentication mechanism and a failure policy are needed.
- Vault zeroize verification *(R2-15)* adds per-slot readback and a sticky
  fault to the hardware contract.
- Datapath area is large: the estimate for a full multi-algorithm datapath is
  100-300k LUTs (`FIRMWARE_REQUIREMENTS.md:342-347`), so FPGA bring-up will be
  partial.

## Alternatives considered and rejected

1. **All-software state protection.** Rejected: software cannot resist rollback
   of its own storage or a fault on its own compare (`LMS_XMSS.md` §9.7).
2. **All-hardware signing (firmware only requests a signature).** Rejected for
   now: parameter sets and policies are still moving, and an opaque hardware
   signer cannot be validated against the golden model. The SSE exposes
   primitives, not policy.
3. **A new seventh MMIO window.** Rejected: no address space exists, and it
   would change the window geometry that the ABI freezes.
4. **A vendor secure element as the whole answer.** Rejected as the primary
   design: it is closed, unverifiable here, and not in the source. It can be an
   additional floor component later.
5. **Put the datapath in the instruction RAM / microcode only.** Rejected as
   the only mechanism: microcode is 1024 × 16 B (`register_schema.toml:488-497`),
   which is a control store, not a Keccak or NTT datapath.
6. **Keep the 0x0F8 CAPABILITIES bring-up register as the SSE interface.**
   Rejected: it is not schema-owned and is read-only
   (`pqforge_csr.sv:8-10, 65`). The SSE needs schema-owned RW/WO registers.

## Engineering resolutions (2026-12-23, owner may override)

- Wear counters live in the SSE; `STS_WEAR_USED`/`STS_WEAR_QUOTA` are added at 0x0D8/0x0DC (resolution 7).
- Two arena profiles: constrained 256 pages (1 MiB) and extended 1,280 pages (5 MiB), both with `U = 3` (resolutions 2, 10; follow-up).
- Secure element default: SPI, mutual authentication by HMAC challenge-response with a device-unique symmetric OTP key - not certificate-based; **owner sign-off required** (procurement) (resolution 4).
- X25519 is implemented in the firmware transport layer by a vetted audited implementation outside the FIPS boundary; the accelerator/HAL does not host it (resolution 5).

### Crypto-agility resolution (2026-12-23, owner may override)

- New registers `STS_DOMAIN_SELECT` (0x0E0) and `STS_DOMAIN_STATUS` (0x0E4); `STS_FLOOR`/`STS_FLOOR_BLOCK` report the selected domain.
- The vault is algorithm-agnostic: slots hold wrapped blobs and are reused after retirement.
- Kernel traits and the PQCore registry are the algorithm truth; adding an algorithm needs no OTP or register-map change.
- Domain switch is refused while a reservation is outstanding; mismatches and unavailable floors fail closed.

## Proposed resolutions (needs owner sign-off)

- `KEY_VAULT_ZEROIZE_STATUS` at key-vault `0x014` with a per-slot empty bitmap,
  a sticky verify-failed bit and the firmware protocol:
  `HARDWARE_INTEGRATION.md` §10.2, `KEY_MANAGEMENT.md` §12.3.
- Secure-element command set and authentication: `HARDWARE_INTEGRATION.md`
  §10.1, `KEY_MANAGEMENT.md` §12.7.
- Wear accounting: per-key quota and erased-page counters in the arena
  directory, with no new MMIO required: `HARDWARE_INTEGRATION.md` §10.3.

## References

`docs/plans/HARDWARE_INTEGRATION.md`; `pqforge_hal/register_schema.toml`;
`pqcore/docs/hw/KERNEL_SPEC.md`; `pqcore/docs/planning/HARDWARE_ENABLEMENT.md`;
`docs/RTL_COSIM_AND_ACCELERATION.md`.
