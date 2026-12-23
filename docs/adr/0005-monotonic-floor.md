# ADR 0005: Monotonic floor for stateful signature indices

## Status

Accepted by the owner on 2026-12-23 (locked decision 1, refined by round-2
decision R2-11). The OTP block floor is already implemented; the hardware
monotonic counter in a secure element is the accepted target. No hardware has
been tested; no FIPS, CC, EUCC or MISRA compliance is claimed.

## Locked decisions (2026-12-23)

| Locked decision | Consequence |
| --- | --- |
| OTP block floor **and** hardware monotonic counter; effective floor = max of both; the AON counter is never cleared by a zeroize reset | `effective = max(counter, otp_floor, journal_index)`; the counter is never cleared by a zeroize reset |
| OTP block size is per-parameter-set metadata | The block is stored per key in the journal header, not as a global constant |
| OTP budget per set, capped at 256 B per key, recorded at provisioning (R2-3) | The floor is finite per key; the sum across keys must fit the OTP window |
| The monotonic counter is held by a tamper-resistant secure element; no battery-backed AON counter (R2-11) | The counter lives in an external SE on the I/O bus, not in the SoC's always-on domain |

This closes the old open question "exact floor mechanism: discrete monotonic
counter vs OTP block floor and its window size", and the round-2 counter
retention question.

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
   (journal header byte 14, `floor_block_log2`), not one global constant. The
   existing `kFloorBlockSize = 1024` becomes only a default. Each key's budget
   is computed from height and block size, is capped at 256 bytes, and is
   recorded at provisioning *(R2-3)*.
3. **The hardware counter is exact:** it advances per reservation and lives in
   a **tamper-resistant secure element** *(R2-11)*, not in the SoC's AON domain.
   The SE is an external component on the I/O bus with its own retention.
4. **The counter is never cleared by a zeroize reset.** A zeroize reset clears
   keys, not the floor; the SE owns its retention and must not receive a
   counter-clear command.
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
- Per-set block sizes and per-key budgets let small trees use fine blocks and
  large trees fit the 2048-byte OTP window.
- The SE removes the battery-backed AON counter from the SoC.

Negative:

- Two floor mechanisms to provision, test and recover, and they can disagree
  after a crash.
- OTP wear: one bit per block, so `block` signatures per bit; the per-domain
  floor bounds each domain's share.
- The secure element adds an external component, a bus, a driver, a failure
  policy and its own wear limit. One SE transaction per reservation can
  dominate latency.
- If the bus to the SE is not authenticated, a fake SE can replay a lower
  counter; the counter is only as trustworthy as that link.
- The block-size metadata must be authenticated with the record or an attacker
  could lower it; it sits inside the MAC-covered header.
- If the counter and the journal are rolled back together, reuse is possible
  unless the SE is in a separate security domain (`LMS_XMSS.md` §8.3).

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
8. **A battery-backed AON counter in the SoC.** Rejected by R2-11 in favour of
   the secure element: no battery retention, and the SE is tamper-resistant.

## Engineering resolutions (2026-12-23, owner may override)

- The constrained arena is **256 pages** (the extended profile is 1,280) and
  the secure-element counter remains the exact primary floor; per-set block
  sizes are chosen so each key's OTP floor fits 256 B, e.g. 16,384-leaf blocks
  at `h=25` (resolutions 2, 9). Four floored keys plus 144 B non-floor =
  1,168 B of 2,048 B *(superseded by the crypto-agility resolution below: OTP
  is per domain, not per key)*.
- `h = 25` signs in the extended arena profile (1,280 pages), so a 16,384-leaf block at `h=25` is a real configuration; the constrained profile keeps it verify-only.
- The SE interface default is SPI with HMAC mutual authentication under an OTP symmetric key; the part needs owner sign-off (resolution 4).

### Crypto-agility resolution (2026-12-23, owner may override)

- One monotonic floor and one secure-element counter range per **domain**, not per key. The OTP floor table is 8 × 64 B with a 1,024 B pool.
- The SE must keep per-domain counters; a single global counter would let one domain's advance raise another's floor.
- A 64-byte domain entry holds a 384-bit floor, so the minimum block is 131,072 leaves at h=25. The SE counter remains the exact primary floor.

## Proposed resolutions (needs owner sign-off)

- OTP allocation: per domain, not per key - 512 B root/helper, 8 × 64 B floors,
  1,024 B pool. A 64-byte domain entry holds a 384-bit floor, so the minimum
  block is 4 at h=10, 256 at h=16, 4,096 at h=20 and 131,072 at h=25;
  `STATEFUL_TREE_STORAGE.md` §10.2.
- Secure-element command set, authentication and failure behavior:
  `KEY_MANAGEMENT.md` §12.7 and `HARDWARE_INTEGRATION.md` §10.1.

## References

`docs/plans/STATEFUL_TREE_STORAGE.md` §5.4, §6;
`docs/plans/KEY_MANAGEMENT.md` §5.4; `docs/FIRMWARE_REQUIREMENTS.md` §3.6;
`pqcore/docs/planning/LMS_XMSS.md` §8.3-8.4, §9.7.
