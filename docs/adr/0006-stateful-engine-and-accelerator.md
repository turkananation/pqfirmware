# ADR 0006: Stateful Signature Engine and accelerator

## Status

Proposed. The register schema, firmware HAL and PQCore kernel contracts exist;
the SSE block and the cryptographic datapath do not. No hardware has been
tested; no FIPS, CC, EUCC or MISRA compliance is claimed.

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
   window, using reserved words at `0x040-0x0CC` and never moving an existing
   offset (`docs/plans/HARDWARE_INTEGRATION.md` §3).
2. The SSE owns: the monotonic counter interface, key-slot access, the
   HMAC-SHA-256 engine, journal DMA, the auth-path cache, the redundant
   FI-guarded index comparator and the zeroize/tamper path.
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
- The SSE is a new high-value fault target: it needs redundant state, FI
  sensors and its own zeroize, none of which exists.
- Datapath area is large: the estimate for a full multi-algorithm datapath is
  100-300k LUTs (`FIRMWARE_REQUIREMENTS.md:342-347`), so FPGA bring-up will be
  partial.
- The always-on counter domain adds retention, backup-battery and CDC concerns.

## Alternatives considered and rejected

1. **All-software state protection.** Rejected: software cannot resist rollback
   of its own storage or a fault on its own compare (`LMS_XMSS.md` §9.7).
2. **All-hardware signing (firmware only requests a signature).** Rejected for
   now: parameter sets and product decisions are still moving
   (`FIRMWARE_REQUIREMENTS.md:319-327`), and an opaque hardware signer cannot be
   validated against the golden model. The SSE exposes primitives, not policy.
3. **A new seventh MMIO window.** Rejected: no address space exists, and it
   would change the window geometry that rule 1 of the ABI freezes.
4. **A vendor secure element as the whole answer.** Rejected as the primary
   design: it is closed, unverifiable here, and not in the source. It can be an
   additional floor component later.
5. **Put the datapath in the instruction RAM / microcode only.** Rejected as
   the only mechanism: microcode is 1024 × 16 B (`register_schema.toml:488-497`),
   which is a control store, not a Keccak or NTT datapath.
6. **Keep the 0x0F8 CAPABILITIES bring-up register as the SSE interface.**
   Rejected: it is not schema-owned and is read-only
   (`pqforge_csr.sv:8-10, 65`). The SSE needs schema-owned RW/WO registers.

## References

`docs/plans/HARDWARE_INTEGRATION.md`; `pqforge_hal/register_schema.toml`;
`pqcore/docs/hw/KERNEL_SPEC.md`; `pqcore/docs/planning/HARDWARE_ENABLEMENT.md`;
`docs/RTL_COSIM_AND_ACCELERATION.md`.
