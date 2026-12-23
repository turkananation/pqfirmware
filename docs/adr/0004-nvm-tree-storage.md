# ADR 0004: NVM tree storage for LMS/XMSS/HSS

## Status

Proposed. Supersedes nothing. Extends the storage design in
`docs/FIRMWARE_REQUIREMENTS.md` §3 and the implemented `NvmJournal`.
No hardware has been tested; no FIPS, CC, EUCC or MISRA compliance is claimed.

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
2. Extend the record to **v2** with an 8-word index vector, exhaustion flag,
   epoch, 800-byte auth path and a device-bound HMAC-SHA-256 tag
   (`docs/plans/STATEFUL_TREE_STORAGE.md` §5.5).
3. Store tree material in a **separate authenticated node store** with its own
   generation counter, append-only pages and batch commit
   (`STATEFUL_TREE_STORAGE.md` §5.6), not in the journal slots.
4. Use a **full-tree cache only for `h <= 10`** (32 KiB at `n=32`, which is what
   PQCore already materializes: `pqcore-lms/src/lms.rs:19-33`). Use BDS with
   `k=2` plus the node store for `h >= 15` (`STATEFUL_TREE_STORAGE.md` §4).
5. Recover conservatively: every reservation that may have been signed is
   **burned**, never reused (`nvm_journal.cpp:294-330`).
6. Add the missing exhaustion guard before the last leaf, matching
   `LmsStateStore` (`state_store_lms.cpp:95-98`) and FR-STS-11.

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

- Two slot writes per signature (768 B today, 2 KiB at v2) plus two syncs, so
  NVM wear is two cycles per signature and the latency is NVM-bound.
- A reservation that is never signed still consumes an index; availability
  decreases with every crash.
- External node store needs a DMA path and a compaction policy that do not
  exist today.

## Alternatives considered and rejected

1. **Single-slot record (as PQCore's `Journal` over `StateStore`).** Rejected as
   the device authority: `pqcore-lms/src/state.rs:403-415` uses a
   compare-and-swap over one logical record and relies on the platform store for
   durability. The firmware's two physical slots give a fallback when one slot is
   torn without assuming the store is atomic. PQCore's design remains valid on a
   filesystem with atomic rename.
2. **Always keep the full tree.** Rejected: 32 MiB at `h=20` and 1 GiB at
   `h=25` per key exceed all on-chip memory and the 8 KiB host NVM
   (`bsp/sim_host/sim_nvm.hpp:21`).
3. **Always recompute from the seed.** Rejected for `h >= 15`: it is `O(2^h)`
   hashes per signature; the PQCore traversal itself calls heights above 10
   "impractical" for LMS (`pqcore-lms/src/traversal.rs:6-8`).
4. **Store the whole tree in OTP.** Rejected: OTP is one-way and only 2048 bytes
   (`register_schema.toml:364-371`); it cannot hold even an `h=10` tree, and it
   could never be updated.
5. **Put the node store in the MMIO shared-I/O window.** Rejected: shared I/O
   is explicitly not for secrets (`register_schema.toml:56-60`), and cached
   nodes are derived from secret seeds (`LMS_XMSS.md:1288-1292`).
6. **Trust the NVM's own atomicity.** Rejected: `INvm` says writes are expected
  to be atomic but the state store still verifies every record by read-back
  because a torn write must be detected, not assumed away
  (`include/pqfw/hal/i_nvm.hpp:4-8`).

## References

`docs/plans/STATEFUL_TREE_STORAGE.md`; `docs/FIRMWARE_REQUIREMENTS.md` §3;
`docs/MEMORY_MAP.md`; `pqcore/docs/planning/LMS_XMSS.md` §3, §5, §8.
