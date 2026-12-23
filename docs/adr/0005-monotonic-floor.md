# ADR 0005: Monotonic floor for stateful signature indices

## Status

Accepted by the owner on 2026-12-23 (locked decision 1). The OTP block floor is
already implemented; the hardware monotonic counter is the accepted target.
No hardware has been tested; no FIPS, CC, EUCC or MISRA compliance is claimed.

## Locked decisions (2026-12-23)

| Locked decision | Consequence |
| --- | --- |
| OTP block floor **and** hardware monotonic counter; effective floor = max of both; the AON counter is never cleared by a zeroize reset | `effective = max(counter, otp_floor, journal_index)`; the counter lives in the always-on domain and only a power-on reset reloads it |
| OTP block size is per-parameter-set metadata | The block is stored per key in the journal header, not as a global constant |

This closes the old open question "exact floor mechanism: discrete monotonic
counter vs OTP block floor and its window size".

## Context

An authenticated journal alone cannot stop an attacker who restores an old NVM
image **and** the matching old MAC: both live on the same device. The floor
must be outside the rewritable region (`FIRMWARE_REQUIREMENTS.md:214-229`).
PQCore states the same invariant: a counter in the same flash/disk as the
journal is not anti-rollback, because a restore resets both
(`pqcore/docs/planning/LMS_XMSS.md` §8.3, lines 1096-1098).

The implemented firmware floor is an OTP bitfield: one bit per 1024 leaves
(`kFloorBlockSize = 1024`), read over 32 OTP words, giving 1 Mi leaves per
128 bytes of OTP (`include/pqfw/crypto/nvm_journal.hpp:105-107`;
`src/crypto/nvm_journal.cpp:198-252`). A journal index below the floor is
rejected as `kRollback` (`nvm_journal.cpp:283-285, 248-250`).

The reservation authority protocol is explicit that the durable snapshot must
be persisted "in one-way storage (OTP/eFuse or a dedicated monotonic counter)
and restore it on boot. Saving it in RAM or a rollbackable filesystem defeats
invariant 5" (`pqcore/crates/core/pqcore-abi/src/reservation.rs:40-43`).

## Decision

1. **Both floors are used:** the OTP block floor and a hardware monotonic
   counter. The effective floor is their maximum (and never below the journal's
   durable index).
2. **The OTP block size is per-parameter-set policy recorded in key metadata**
   (journal header byte 11, `floor_block_log2`), not one global constant. The
   existing `kFloorBlockSize = 1024` becomes only a default.
3. **The hardware counter is exact:** it advances per reservation and lives in
   a separate security domain (the always-on domain).
4. **The AON counter is never cleared by a zeroize reset.** Only a power-on
   reset may reload it from non-volatile storage; a zeroize reset clears keys,
   not the floor.
5. **Recovery is forward-only:** a counter ahead of the journal burns indices
   forward; a counter behind the journal lets the journal win and the weakened
   rollback protection is reported; a floor above both is `kRollback`.

## Consequences

Positive:

- Rollback resistance exists even if one floor fails: OTP is one-way by
  physics, and the counter is exact when present.
- The floor is independent of the journal MAC key, so losing the key does not
  lose rollback protection (it loses availability instead).
- Conservative OTP reads (any burned bit counts) make a torn burn fail safe
  (`LMS_XMSS.md` §8.3).
- Per-set block sizes let small trees use fine blocks and large trees fit the
  2048-byte OTP window.

Negative:

- Two floor mechanisms to provision, test and recover, and they can disagree
  after a crash.
- OTP wear: one bit per block, so `block` signatures per bit.
- The counter adds an always-on domain, a retention/backup source, and a
  synchronizer into the core clock domain.
- The block-size metadata must be authenticated with the record or an attacker
  could lower it; it sits inside the MAC-covered header.
- If the counter and the journal are rolled back together, reuse is possible
  unless the counter is in a separate domain (`LMS_XMSS.md` §8.3).

## Alternatives considered and rejected

1. **Journal only (MAC + generation).** Rejected: an attacker who restores both
   slot and MAC replays an old index; integrity is not rollback resistance
   (`LMS_XMSS.md` §8.3, line 1093).
2. **OTP only.** Rejected as the sole floor by locked decision 1: the OTP
   window cannot represent `h=25` at a fine block and cannot represent HSS at
   all; the window is a security parameter.
3. **Hardware counter only.** Rejected as the sole floor: it does not exist on
   any current platform in this repository, and OTP is the backstop that works
   today.
4. **RAM counter.** Rejected: lost on reset, so it protects nothing.
5. **Plain NVM counter.** Rejected: same rollback domain as the journal; the
   requirement says "Never" (`FIRMWARE_REQUIREMENTS.md:226`).
6. **One OTP bit per signature.** Rejected for general use: at `h=20` it needs
   128 KiB of OTP; it is only viable for very small trees.
7. **Trusting the NVM's wear-levelling or a filesystem snapshot guard.**
   Rejected: both are software on the same storage, and the attacker model
   includes restoring storage.

## References

`docs/plans/STATEFUL_TREE_STORAGE.md` §5.4, §6; `docs/FIRMWARE_REQUIREMENTS.md`
§3.6; `pqcore/docs/planning/LMS_XMSS.md` §8.3-8.4, §9.7.
