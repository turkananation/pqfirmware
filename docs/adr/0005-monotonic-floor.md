# ADR 0005: Monotonic floor for stateful signature indices

## Status

Proposed. The OTP block floor is already implemented; the hardware monotonic
counter is the proposed target. No hardware has been tested; no FIPS, CC, EUCC
or MISRA compliance is claimed.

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

1. **OTP block floor stays** as the always-present anchor (works with no extra
   hardware, one-way by physics).
2. **A hardware monotonic counter is the target floor** for exactness: it
   advances per reservation and lives in a separate security domain
   (always-on domain; see `docs/plans/HARDWARE_INTEGRATION.md` §6).
3. **Effective floor = max(hardware counter, OTP floor, journal index).** The
   journal may be ahead of both; neither may be behind the journal's durable
   value without a rollback error.
4. **The block size is a declared security parameter**, chosen per parameter
   set and documented, never defaulted. At `h=25` a 1024-leaf block would need
   4 KiB of OTP, twice the available window, so the block must be at least
   2048 leaves; for HSS (up to 2^200 leaves) a block floor cannot represent the
   space at all and exactness must come from the counter.
5. **A zeroize reset must not clear the counter**; only a power-on reset may
   reload it from non-volatile storage.

## Consequences

Positive:

- Rollback resistance exists today with only OTP, and improves to exactness
  when a counter exists.
- The floor is independent of the journal MAC key, so losing the key does not
  lose rollback protection (it loses availability instead).
- Conservative OTP reads (any burned bit counts) make a torn burn fail safe
  (`LMS_XMSS.md` §8.3).

Negative:

- With OTP only, a rollback can reuse at most `block_size` leaves; the window
  is a real security parameter.
- OTP wear: one bit per block, so `leaves/block` signatures per bit.
- The counter adds a separate always-on domain, its own backup/retention, and
  a synchronizer into the core clock domain.
- Counter and journal can disagree after a crash; the recovery must always
  burn forward, which costs availability.

## Alternatives considered and rejected

1. **Journal only (MAC + generation).** Rejected: an attacker who restores both
   slot and MAC replays an old index; integrity is not rollback resistance
   (`LMS_XMSS.md` §8.3, line 1093).
2. **RAM counter.** Rejected: lost on reset, so it protects nothing.
3. **Plain NVM counter.** Rejected: same rollback domain as the journal; the
   requirement says "Never" (`FIRMWARE_REQUIREMENTS.md:226`).
4. **One OTP bit per signature.** Rejected for general use: at `h=20` it needs
   128 KiB of OTP; it is only viable for very small trees.
5. **A counter inside the same flash/secure NVM as the journal.** Rejected for
   the same reason as the plain NVM counter: a whole-device restore resets both.
6. **Trusting the NVM's wear-levelling or a filesystem snapshot guard.**
   Rejected: both are software on the same storage, and the attacker model
   includes restoring storage.

## References

`docs/plans/STATEFUL_TREE_STORAGE.md` §5.4, §6; `docs/FIRMWARE_REQUIREMENTS.md`
§3.6; `pqcore/docs/planning/LMS_XMSS.md` §8.3-8.4, §9.7.
