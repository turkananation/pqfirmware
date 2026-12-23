# ADR 0004: NVM tree storage for LMS/XMSS/HSS

## Status

Accepted by the owner on 2026-12-23 (locked decisions 2-8). Implementation
pending. Supersedes nothing. Extends the storage design in
`docs/FIRMWARE_REQUIREMENTS.md` §3 and the implemented `NvmJournal`.
No hardware has been tested; no FIPS, CC, EUCC or MISRA compliance is claimed.

## Locked decisions (2026-12-23)

| Locked decision | Consequence for this ADR |
| --- | --- |
| OTP floor AND hardware counter, max (1) | The index authority is the journal plus the max floor; the counter survives zeroize resets |
| OTP block size per parameter set in key metadata (2) | Journal header byte 14 `floor_block_log2` |
| All SP 800-208 sets supported (3) | BDS and the external node store are mandatory, including `h=25` |
| Node store both media by height (4) | On-chip NVM for small trees, external authenticated NVM for large |
| BDS `k = 4` (5) | Retained nodes 11, active treehash instances `h-4` |
| Journal is v1 with the expanded layout; no v2, no migration (6) | Magic `JRNL` and version 1 stay; the 384-byte layout is superseded |
| NVM 4 KiB pages, ≥ 100k cycles, atomic writes, ≥ 64 journal pages (7) | Wear-leveled page arena; the wear figure is arithmetic over those numbers |
| Exhaustion: latch, propose re-key, ceremony approves (8) | The exhaustion flag is sticky; REKEY is a ceremony-gated command |

Round 2 (2026-12-23), `R2-n`:

| Id | Locked decision | Consequence for this ADR |
| ---: | --- | --- |
| R2-1 | One shared journal arena with per-key quotas and wear accounting | The arena map and wear counters are per key, not per device only |
| R2-2 | Keep 8 KiB `SimNvm`, add a page/wear decorator | Tests exercise 4 KiB pages, erase cycles and atomic writes without a new model |
| R2-3 | OTP budget per set, capped at 256 B per key, recorded at provisioning | The floor is finite per key and the sum must fit the OTP window |
| R2-4 | Re-key by PQFoundry custody ceremony | The device cannot self-re-key |
| R2-5 | Exhausted key retained verify-only | Verification survives; signing stops |
| R2-6 | External node store: firmware HAL driver first, SSE DMA later | The near-term implementation is a HAL driver |
| R2-7 | Attestation key is stateful LMS/XMSS | It consumes a journal quota and needs exhaustion handling |
| R2-8 | Full SSE FI evaluation before production keys | Production keys are gated on an evaluation that cannot run on this host |
| R2-11 | Counter in a tamper-resistant secure element | No battery-backed counter; a new external component and bus |
| R2-13 | PUF fallback is one-way | The OTP root switch is permanent |

## Context

A stateful hash-based signature is one-time per leaf. Signing twice with the
same leaf reveals enough to forge (`FIRMWARE_REQUIREMENTS.md:117-123`). The
index is therefore a critical security parameter and must be durable,
monotonic, authenticated and unreplayable across power loss, NVM rollback and
fault injection. The tree material is expensive but recomputable from the key
seeds (`pqcore/crates/algos/pqcore-lms/src/state.rs:1-8`).

Sizes make one strategy impossible for all parameter sets: a tree is `2^h*n`
bytes, from 1 KiB (`h=5, n=32`) to 1 GiB (`h=25, n=32`), and HSS of 5 levels at
`h=20` is 160 MiB if every level is cached
(`FIRMWARE_REQUIREMENTS.md:135-155`). The firmware stack has a 16 KiB CSP region
and a 192 KiB RAM region (`docs/MEMORY_MAP.md:9-16`), so only the index and a
small auth path fit on chip.

The implemented firmware journal already provides two MACed slots, an OTP block
floor, a move-only `ReservationToken` and torn-write recovery
(`include/pqfw/crypto/nvm_journal.hpp:6-24`,
`src/crypto/nvm_journal.cpp:254-428`). It is fixed at a 320-byte auth path and a
`u32` index, which excludes `h=16..25` and HSS (`nvm_journal.hpp:101-107`).

## Decision

1. Keep a **two-slot authenticated journal** as the authority for the index,
   generation and the current authentication path, with reserve-before-sign
   (durable write before the signature is computed).
2. **Redefine record v1 in place** with an 8-word index vector, exhaustion
   flag, epoch, 800-byte auth path, per-key floor block and a device-bound
   HMAC-SHA-256 tag (`docs/plans/STATEFUL_TREE_STORAGE.md` §5.5). There is no
   v2 and no migration tooling, because nothing was released *(locked 6)*.
3. Store tree material in a **separate authenticated node store** with its own
   generation counter, append-only 4 KiB pages and batch commit
   (`STATEFUL_TREE_STORAGE.md` §5.6), not in the journal slots. Use on-chip NVM
   for small trees and external authenticated NVM for large trees *(locked 4)*.
4. Use a **full-tree cache only for `h <= 10`** (32 KiB at `n=32`, which is what
   PQCore already materializes: `pqcore-lms/src/lms.rs:19-33`). Use BDS with
   `k=4` plus the node store for `h >= 15` *(locked 3, 5)*.
5. Recover conservatively: every reservation that may have been signed is
   **burned**, never reused (`nvm_journal.cpp:294-330`).
6. On exhaustion, **latch and stop signing**. The device proposes a re-key, and
   only a ceremony approval provisions a new key and epoch *(locked 8)*. The
   pre-lock wrap bug (`nvm_journal.cpp:377-394`) must be fixed with an explicit
   guard matching `LmsStateStore` (`state_store_lms.cpp:95-98`).

## Consequences

Positive:

- One small, auditable durability protocol covers every parameter set; only the
  record length and the tree backend change.
- The index never depends on the node store: losing the node store costs time,
  not security.
- The two-slot design tolerates a torn write at every commit point, as already
  demonstrated on the host (`docs/POST_BOOT_IMPLEMENTATION.md:155-160`).
- It matches the PQCore reservation protocol (`ReservationToken`,
  `ReservationAuthority`) so device and provisioning layer share one model
  (`pqcore/crates/core/pqcore-abi/src/reservation.rs:1-43, 230-445`).

Negative:

- Two slot writes per signature (2 KiB with the expanded record) plus two syncs,
  so NVM wear is two page programs per signature and the latency is NVM-bound.
  With `U = 3` and the two arena profiles - 256 pages constrained, 1,280 pages
  extended - and ≥ 100k-cycle pages with per-key quotas, the arithmetic
  lifetime is ≈ 8.53 million (constrained) or ≈ 42.67 million (extended)
  signatures device-wide. The extended profile is 5 MiB of flash versus 1 MiB.
- A reservation that is never signed still consumes an index; availability
  decreases with every crash.
- The external node store is driven by the firmware HAL first *(R2-6)*, so the
  SSE DMA path is deferred and the CPU pays the node-copy cost initially.
- Supporting `h=25` is a correctness commitment with a very high cold-start
  cost (minutes of tree hashing), not a low-latency feature.
- The re-key path is a PQFoundry custody dependency *(R2-4)*: an exhausted
  device cannot sign again without the ceremony, and the old key stays
  verify-only *(R2-5)*.
- The attestation key now consumes state too *(R2-7)*, so an attestation-tree
  exhaustion can stop attestation independently of signing.
- Production keys are gated on a full SSE fault-injection evaluation *(R2-8)*,
  including silicon glitch/laser testing that cannot run here.

## Alternatives considered and rejected

1. **Single-slot record (as PQCore's `Journal` over `StateStore`).** Rejected as
   the device authority: `pqcore-lms/src/state.rs:403-415` uses a
   compare-and-swap over one logical record and relies on the platform store for
   durability. The firmware's two physical slots give a fallback when one slot is
   torn without assuming the store is atomic. PQCore's design remains valid on a
   filesystem with atomic rename.
2. **A separate v2 record with migration.** Rejected by locked decision 6:
   nothing was released, so a new version would add migration code and a
   compatibility matrix for no user benefit.
3. **Always keep the full tree.** Rejected: 32 MiB at `h=20` and 1 GiB at
   `h=25` per key exceed all on-chip memory (`bsp/sim_host/sim_nvm.hpp:21`).
4. **Always recompute from the seed.** Rejected for `h >= 15`: it is `O(2^h)`
   hashes per signature; the PQCore traversal itself calls heights above 10
   "impractical" for LMS (`pqcore-lms/src/traversal.rs:6-8`).
5. **Store the whole tree in OTP.** Rejected: OTP is one-way and only 2048 bytes
   (`register_schema.toml:427-434`); it cannot hold even an `h=10` tree, and it
   could never be updated.
6. **Put the node store in the MMIO shared-I/O window.** Rejected: shared I/O
   is explicitly not for secrets (`register_schema.toml:56-60`), and cached
   nodes are derived from secret seeds (`LMS_XMSS.md:1288-1292`).
7. **Trust the NVM's own atomicity.** Rejected: `INvm` says writes are expected
   to be atomic but the state store still verifies every record by read-back
   because a torn write must be detected, not assumed away
   (`include/pqfw/hal/i_nvm.hpp:4-8`).
8. **OTP-only floor for large trees/HSS.** Rejected by locked decision 1 and by
   arithmetic: an `h=25` tree needs 4 KiB of OTP at 1024 leaves/bit, twice the
   window, and an HSS index space of up to 2^200 cannot be represented by bits.

## Engineering resolutions (2026-12-23, owner may override)

- Arena grows to **256 pages (1 MiB)** with `U = 3`; split boot 8, attestation 4, four signing keys 48 each, spare 52 (resolutions 2, 10). Per-key wear counters are SSE-owned (resolution 7).
- Two arena profiles: **constrained** 256 pages (`h ≤ 20` signing, `h = 25` verify-only) and **extended** 1,280 pages (all sets signing, 5 MiB of flash). Extended is recommended when h=25 signing is required.
- Attestation key is **`h = 10`** (resolution 1); OTP is allocated per **domain** (512 B root/helper, 8 × 64 B floors, 1,024 B pool) so the key count is unbounded within a domain - one `otp_map` module owns OTP (resolution 8, crypto-agility resolution).
- Exhaustion keeps the terminal record for audit and erases key slots and secret material; verify-only retention is public material only (resolution 8).

### Crypto-agility resolution (2026-12-23, owner may override)

- OTP is allocated per **security domain** (boot, attestation, signing, recovery, reserved), never per key: 512 B root/helper, 8 × 64 B domain floors, 1,024 B pool.
- A re-key stays in its domain above the floor and consumes **no OTP**; the old key is verify-only. The eighth-key problem disappears.
- Algorithm identity (algorithm id, parameter-set id, key id, domain, generation) lives in the journal metadata, not in hardware. Vault slots are reusable and the PQCore registry is the algorithm truth.
- The SSE exposes `STS_DOMAIN_SELECT`/`STS_DOMAIN_STATUS` plus the selected domain's `STS_FLOOR`; fail closed on a domain mismatch or an unavailable floor.

## Proposed resolutions (needs owner sign-off)

- Per-key wear quotas and the **256-page** arena split (boot 8, attestation 4,
  four signing keys 48 each, 52 spare - resolution 2):
  `STATEFUL_TREE_STORAGE.md` §10.1. An `h=20` key needs 32 pages to exhaust
  its tree, so four fit the 192 assigned; an `h=25` key needs 1,007 pages and
  has 1,024 in the extended profile.
- Attestation-key journal quota: `h=10` is resolved and 4 arena pages are
  assigned; the formula is `ceil(2^h × 3 / 100,000)` pages:
  `STATEFUL_TREE_STORAGE.md` §10.5.
- Exhausted-key retention and zeroization order: `STATEFUL_TREE_STORAGE.md`
  §10.4 (verify-only fields retained; seeds, auth path, BDS and MAC key wiped;
  new key provisioned before the old one is destroyed).

## References

`docs/plans/STATEFUL_TREE_STORAGE.md`; `docs/FIRMWARE_REQUIREMENTS.md` §3;
`docs/MEMORY_MAP.md`; `pqcore/docs/planning/LMS_XMSS.md` §3, §5, §8.
