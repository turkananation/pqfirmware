# A/B update metadata

Status: draft. Host simulation only. This describes the two-copy update
metadata implemented in `include/pqfw/boot/ab_update.hpp` and
`src/boot/ab_update.cpp`, with the anti-rollback counter in
`include/pqfw/boot/anti_rollback.hpp` / `src/boot/anti_rollback.cpp`, exercised
by `tests/unit/test_ab_update.cpp`.

## 1. Overview

`AbUpdateManager` keeps the state of three image slots (A, B, Recovery) in two
identical metadata copies in NVM:

- Each copy carries a generation and a CRC-32C. The valid copy with the
  highest generation wins.
- Every mutation writes the **inactive** copy, syncs, and verifies the
  read-back before it becomes the newest state. A torn write therefore falls
  back to the previous committed copy.
- A newly staged image is `Pending` with a bounded trial-boot count. A
  successful session confirms it; a failed or exhausted trial marks it
  `Failed` and falls back to another slot.
- Staging is refused when the image SVN is below the OTP anti-rollback floor,
  and the floor only advances after the new image has booted successfully.

The manager stores metadata only. Image bytes are written by the caller into
`image_offset(slot)`; writing the running slot's image is refused by the
update flow, not by that pure offset computation (header comment).

## 2. NVM layout

Relative to the constructor's `base_offset`:

| Offset | Size | Contents |
| ---: | ---: | --- |
| 0 | 140 | metadata copy 0 (`kRecordBytes`) |
| 140 | 140 | metadata copy 1 |
| 280 | 1024 | image slot A (`kImageSlotBytes`) |
| 1304 | 1024 | image slot B |
| 2328 | 1024 | image slot Recovery |

Constants:

| Constant | Value |
| --- | ---: |
| `kMagic` | `0x41424D44` (`"ABMD"`) |
| `kVersion` | 1 |
| `kSlotRecords` | 3 |
| `kSlotRecordBytes` | 40 |
| `kCopies` | 2 |
| `kRecordBytes` | 140 (`16 + 3*40 + 4`) |
| `kMetadataBytes` | 280 |
| `kImageSlotBytes` | 1024 |
| `kImageRegionOffset` | 280 |
| `kMaxTrialBoots` | 2 |

`image_offset(slot) = base_offset + 280 + slot_index * 1024`, where
`slot_index` is 0 for A, 1 for B and 2 for Recovery.

## 3. Metadata record layout

All multi-byte fields are big-endian (`write_be32` / `read_be32`).

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `0x41424D44` |
| 4 | 4 | version = 1 |
| 8 | 4 | generation |
| 12 | 4 | active slot (`0` A, `1` B, `2` Recovery, `0xFF` none) |
| 16 | 40 | slot record A |
| 56 | 40 | slot record B |
| 96 | 40 | slot record Recovery |
| 136 | 4 | CRC-32C over bytes `0 .. 135` |

Slot record (40 bytes):

| Offset | Size | Field | Encoding |
| ---: | ---: | --- | --- |
| 0 | 1 | state | 0 empty, 1 pending, 2 confirmed, 3 failed |
| 1 | 4 | SVN | big-endian |
| 5 | 1 | trial boots remaining | |
| 6 | 2 | not written | zero-filled by `persist` |
| 8 | 32 | image digest | SHA3-256-sized digest supplied by the caller |

`UpdateSlotState`: `kEmpty = 0`, `kPending = 1` ("staged, on trial"),
`kConfirmed = 2` ("booted successfully"), `kFailed = 3` ("trial failed or
exhausted").

`read_copy` rejects a record as invalid (`kInvalidArgument`) when the magic or
version is wrong, the active slot is neither `0xFF` nor 0..2, or a slot
state is greater than 3. A CRC mismatch is `kCrcMismatch`.

## 4. Commit protocol

`persist(proposed)`:

1. `generation = metadata_.generation + 1`.
2. Select the inactive copy: `(newest_copy_ == 0) ? 1 : 0`.
3. Serialize magic, version, generation, active and the three slot records;
   compute and append CRC-32C.
4. `write_attempts_++`; `nvm.write(offset, 140 bytes)`.
5. `nvm.sync()`.
6. Read the copy back. Any read error or a generation mismatch is
   `kIntegrityFailed`.
7. Only then set `newest_copy_` and adopt the new metadata in RAM.

Consequences:

- The copy holding the newest committed state is never overwritten, so a
  power loss during step 4 or 5 can only damage the older copy.
- The in-memory state is unchanged when a step fails; the operation returns the
  NVM error.
- Generation is a 32-bit counter with no explicit wrap handling in the source
  (not specified in the source what happens after `0xFFFFFFFF`).

## 5. Startup and copy selection

`initialize()` reads both copies:

| Situation | Result |
| --- | --- |
| both valid | higher generation wins; on a tie copy 0 wins |
| exactly one valid | that copy is used; `recoveries_++` |
| neither valid, the 280 bytes are all `0xFF` | valid empty state (active = none, all slots empty) |
| neither valid, anything else | `kIntegrityFailed` |

Implementation note: `initialized_` is set to `true` before the blank-store
check (`ab_update.cpp` lines 168-182), so after a `kIntegrityFailed` return
`initialized()` already reports true while the metadata is still the default
empty state. A caller must treat the error as fatal rather than continue.

## 6. Slot selection, trial boot and fallback

`select_boot_slot()`:

1. Not initialized -> `kNotInitialized`.
2. If the active slot is valid and `Confirmed` -> return it (no NVM write).
3. If the active slot is `Pending`:
   - `trial_boots > 0`: decrement, persist, return the active slot;
   - `trial_boots == 0`: mark it `Failed`, persist, continue.
4. Fallback: the first of A/B that is **not** the active slot and is
   `Confirmed`; then Recovery if `Confirmed`; otherwise `kNotFound`.
5. Persist the fallback as active and return it.

Every call to `select_boot_slot()` while a slot is `Pending` consumes one trial
boot; there is no per-boot "already selected" latch, so repeated calls in one
session exhaust the two trials (the test does exactly this).

`confirm_boot(slot)` requires the slot to be `Pending`, sets it `Confirmed`,
clears trials, makes it active, persists, and only then calls
`AntiRollback::commit(svn)`. A confirmed slot cannot be confirmed again
(`kInvalidState`).

`fail_boot(slot)` requires `Pending`, marks it `Failed`, clears trials, switches
active to the fallback if one exists, persists, and returns the fallback result
(`kNotFound` when no fallback exists, but the `Failed` state is still
persisted).

Other operations:

| Operation | Rules |
| --- | --- |
| `stage_update(target, svn, digest)` | initialized and slot valid (`kInvalidArgument`), digest exactly 32 bytes (`kInvalidLength`), target is not the running slot (`kInvalidState`), `svn >= OTP floor` (`kRollback` and other anti-rollback errors), then state = `Pending`, trials = 2, persist |
| `activate_staged()` | first `Pending` slot in A, B, Recovery order becomes active; `kNotFound` if none |
| `invalidate(slot)` | clears state, SVN, trials and digest; clears active if it was that slot; persists |
| `rollback_to_recovery()` | Recovery must be `Confirmed` (`kNotFound`), sets active = Recovery and persists |

`invalidate` is the documented way to discard an image that failed
verification before boot.

## 7. Anti-rollback SVN floor

`AntiRollback` stores an SVN in one OTP/eFuse word using thermometer code:

- value N is the low N bits set; decoding is `popcount`;
- maximum counter value is 31 (all 32 bits set is reserved);
- any non-thermometer word is rejected as damaged (`kIntegrityFailed`) and
  poisons the instance;
- `check(image_svn)` accepts `image_svn >= current`;
- `commit(image_svn)` refuses below current (`kRollback`), does nothing when
  equal, and otherwise re-reads OTP, burns the new thermometer value, reads it
  back and requires the decoded value to equal the new SVN;
- a torn or mismatched burn, a read error or a failed burn permanently poisons
  the instance (`kFaultLatched` afterwards); the header comment says recovery
  is zeroize plus reset.

The A/B manager stages only at or above the floor and advances the floor via
`commit` after a successful confirm. A failed trial never advances it.

## 8. Power-loss state matrix

| Power loss at | What survives | Recovery |
| --- | --- | --- |
| before a metadata write | previous committed copy | normal initialize |
| during the write to the inactive copy | previous copy intact; target copy torn | initialize picks the valid copy; `recoveries_++` |
| after write, before sync | as above (the store may or may not have the bytes) | CRC decides |
| after sync, before read-back verify | new copy is complete but RAM says otherwise | next initialize sees it as newest |
| during `select_boot_slot` trial decrement | old or new trial count | the highest-generation copy wins; the count is either the old value or one lower |
| during `activate_staged` | active is old or new | highest-generation copy wins |
| during `confirm_boot` persist | Pending or Confirmed | floor is advanced only after persist succeeded |
| after confirm persist, before OTP burn | Confirmed slot, old floor | the floor is never advanced for an image whose Confirmed state did not persist first; it can lag behind |
| during OTP burn | partially burned thermometer word | the counter validates as damaged and the instance is poisoned (`kFaultLatched`) until zeroize + reset |

`tests/unit/test_ab_update.cpp` injects a failure at every mutating NVM
operation for the first eight operations of a stage/activate/select/confirm
sequence and asserts after reboot that:

- slot A is never lost;
- B is either absent (`Empty`) or a fully committed record (`Pending`,
  `Confirmed` or `Failed`), never torn;
- a `Pending` B carries exactly the staged digest;
- boot selection returns A or B.

It also corrupts the last byte of the second metadata copy
(`kBase + 2*kRecordBytes - 1`) and asserts that initialization recovers
(`recoveries() >= 1`), that A is still `Confirmed` and that A still boots.

## 9. Worked example

Starting from a blank store at base `0x100`, staging digest
`10 11 ... 2F` with SVN 1 into A produces (copy 0; copy 1 is erased `FF`):

```text
41 42 4D 44   magic "ABMD"
00 00 00 01   version
00 00 00 01   generation 1
00 00 00 FF   active = none (A is only staged)
01 00 00 00 01 02 00 00 10 11 ... 2F   slot A: Pending, SVN 1, trials 2
00 00 ... 00                          slot B: Empty
00 00 ... 00                          slot Recovery: Empty
87 58 B2 59   CRC-32C
```

After `activate_staged`, `select_boot_slot` (consumes one trial) and
`confirm_boot(A)`, the newest copy (copy 1, generation 4) is:

```text
41 42 4D 44   magic
00 00 00 01   version
00 00 00 04   generation 4 (one increment per persist)
00 00 00 00   active = A
02 00 00 00 01 00 00 10 11 ... 2F   slot A: Confirmed, SVN 1, trials 0
00 00 ... 00                      slot B: Empty
00 00 ... 00                      slot Recovery: Empty
C3 5A 68 0D   CRC-32C
```

The OTP anti-rollback counter is now 1 (thermometer word `0x00000001`). Both
examples were produced by running the actual implementation against the host
simulation NVM/OTP models.

## 10. Error codes

| Error | Meaning here |
| --- | --- |
| `kInvalidArgument` | not initialized or invalid slot in `confirm`/`fail`/`stage`/`invalidate`; bad magic/version/active/state on read |
| `kInvalidLength` | digest is not 32 bytes |
| `kInvalidState` | staging over the running slot; confirming or failing a non-Pending slot |
| `kNotInitialized` | operation before `initialize` |
| `kNotFound` | no bootable slot; no pending slot to activate; Recovery not confirmed |
| `kRollback` | SVN below the OTP floor (staging), or from `AntiRollback` |
| `kIntegrityFailed` | both copies corrupt in a non-blank store; read-back mismatch after a write; OTP counter damage |
| `kFaultLatched` | the anti-rollback instance is poisoned |
| `kCrcMismatch` | metadata copy CRC mismatch (treated as an invalid copy by `initialize`) |

NVM errors from the underlying store are propagated unchanged.

## 11. Security rules

- An image is never staged over the running slot.
- The SVN floor is checked before staging and advanced only after a successful boot.
- Every metadata write is verified by read-back and CRC before it is trusted.
- The newest committed copy is never the write target.
- Trial boots are bounded; an exhausted trial is marked failed rather than retried forever.
- A torn or inconsistent OTP counter poisons the anti-rollback instance instead of guessing.
- Image bytes are not stored by the manager; the digest in the record is metadata, and image verification is the caller's job (`ImageVerifier`, same rules for Recovery).

## 12. Non-claims

- Only the host simulation NVM/OTP models were used. No real flash, eFuse or
  power loss was tested.
- The digest is stored, not verified, by this module; nothing here proves an
  image matches it.
- The NVM contract assumes record-level power-fail atomic writes; the
  simulation does not model wear, bit flips over time or partial pages.
- No hardware monotonic counter is used; the floor is OTP-based and coarse.
- Generation wrap behaviour is not specified in the source.
- No FIPS 140-3, CC, EUCC or MISRA compliance is claimed.
