# NVM stateful-signature journal

Status: draft. Host simulation only. This describes the two-slot authenticated
journal implemented in `include/pqfw/crypto/nvm_journal.hpp` and
`src/crypto/nvm_journal.cpp`, tested by `tests/unit/test_nvm_journal.cpp`. The
design rationale is in `docs/FIRMWARE_REQUIREMENTS.md` section 3.

## 1. Overview

A stateful hash-based signature (LMS/XMSS/HSS) may use each one-time leaf
exactly once. The journal is the crash-safe record of the leaf index:

- two identical 384-byte slots; a record is valid only when its CRC-32C and MAC
  both verify and its state is consistent, and of the valid records the highest
  generation wins;
- **reserve before sign**: the index is durably advanced before the caller may
  sign, and the caller receives a move-only `ReservationToken`, never a bare
  index;
- **commit** records the auth path and clears the reservation;
- **recovery never reuses a possibly-signed leaf**: a torn slot or a durable
  reserve without a commit burns the reservation and advances;
- an **OTP floor** outside the rewritable region bounds how far a rollback can
  go;
- the MAC key is a typed `KeySlotTable` handle and the MAC itself is injected
  (`IJournalMac`; production is intended to bind PQCore HMAC-SHA-256, tests use
  a deterministic keyed test MAC).

State machine:

```text
Idle --reserve--> Reserved --commit--> Committed
                      |
                      +--abort / reboot recovery--> burned (index stays advanced)
```

## 2. Slot layout

Two slots at `base_offset + slot * 384`. All fields are written with the
little-endian helpers of `src/crypto/nvm_journal.cpp` (this format is
little-endian, unlike the transport and update metadata).

| Offset | Size | Field | Notes |
| ---: | ---: | --- | --- |
| 0 | 4 | magic | constant `0x4A524E4C` ("JRNL" as a big-endian word); on disk little-endian it reads `4C 4E 52 4A` |
| 4 | 2 | version | 1 |
| 6 | 4 | flags | bit 0 committed, bit 1 reserved; exactly one must be set |
| 8 | 4 | generation | must be non-zero |
| 12 | 4 | index | the next leaf to reserve |
| 16 | 4 | reserved | the leaf currently in use, or `0xFFFFFFFF` (none) |
| 20 | 4 | auth length | 0..320 |
| 24 | 320 | auth path | LMS h=10, n=32 |
| 344 | 32 | MAC | over bytes `0 .. 343` |
| 376 | 4 | CRC-32C | over bytes `0 .. 375` |
| 380 | 4 | zero padding | written as zero; the purpose of these bytes is not specified in the source |

Constants:

| Constant | Value |
| --- | ---: |
| `kMagic` | `0x4A524E4C` |
| `kVersion` | 1 |
| `kAuthPathBytes` | 320 |
| `kMacBytes` | 32 |
| `kHeaderBytes` | 24 |
| `kRecordBytes` | 384 |
| `kNoReservation` | `0xFFFFFFFF` |
| `kFloorBlockSize` | 1024 |

Note on the field packing: flags is an explicit 16-bit field at offset 6 and
generation a 32-bit field at offset 8, so no field overlaps another. Earlier
revisions wrote flags as a 32-bit word at offset 6, which transiently
overwrote bytes 8-9 before generation was written; the record was repacked
with `write_le16_field` and the offsets are asserted disjoint at compile time
(`nvm_journal.hpp`). Version stays 1 because nothing has been released.

### MAC and CRC coverage

- MAC = `IJournalMac::compute(key_handle, record[0..344), out)`, written at
  344. The key handle must resolve to an `Active` key slot.
- CRC-32C = `crc32c(record[0..376))`, written at 376.

Both are recomputed on read; a mismatch makes the record **invalid**, not
fatal.

### Record validity (`read_slot`)

A slot is valid only if all of the following hold:

1. it is not entirely erased (`0xFF`);
2. magic and version match;
3. the stored CRC matches;
4. the key handle resolves to an active slot (a key error is propagated:
   `kInvalidArgument` for handle 0, `kOutOfRange` for a handle past the table,
   `kInvalidState` for a free or retired slot);
5. the stored MAC matches, compared in constant time;
6. `auth_length <= 320`;
7. exactly one of the committed/reserved flags is set;
8. `reserved == 0xFFFFFFFF` or `reserved + 1 == index`;
9. `generation != 0`.

A record failing 1-3, 5-9 is treated as invalid (torn or foreign). A key error
from 4 is returned as an error.

## 3. OTP floor

The floor anchors the index outside NVM:

- OTP bits are one-way. The journal uses `kFloorBlockSize = 1024` leaves per
  OTP bit: burning block `b` means "no leaf below `(b+1) * 1024` may be used".
- `read_floor` scans 32 OTP words starting at `otp_word_base` (one bit per
  block = 1024 blocks = 1,048,576 leaves) and returns
  `(highest burned block + 1) * 1024`, or 0 when nothing is burned.
- `burn_floor_block(b)` ORs one bit into the word (a no-op if already set).
- `advance_floor()` burns every block from `floor_/1024` up to
  `index_/1024 - 1`, re-reads the floor, and returns `kRollback` if
  `index_ < floor_`.

Security consequence: a rollback attacker who restores an old NVM image and
its MAC can reuse at most the leaves inside the current unflushed block (up to
1023 leaves). The block size is the documented security parameter
(`FIRMWARE_REQUIREMENTS.md` 3.6), not a default to be changed silently.

## 4. State machine and API

| Operation | Effect |
| --- | --- |
| `initialize()` | reads the floor and both slots, selects the highest-generation valid record, rejects records below the floor, performs recovery (section 6); a blank journal returns `kNotInitialized`; a second call is `kInvalidState` |
| `provision(initial_index)` | first-time use: both slots must be erased, `initial_index >= floor`; writes slot 0 committed with generation 1, sets generation 1 and advances the floor |
| `reserve()` | requires initialized and no outstanding reservation; writes the **inactive** slot with `index = leaf + 1`, `reserved = leaf`, committed = false; on success advances the in-memory index, marks the reservation and returns the token `(leaf, generation)`; on write failure sets `initialized_ = false` |
| `commit(token, auth_path)` | requires a valid token whose index and generation match; rewrites the active slot as committed with no reservation and the auth path; advances generation; invalidates the token; advances the floor |
| `abort(token)` | if the token matches the reservation, rewrites the active slot as committed with the current auth path and no reservation; always invalidates the token; the index is **not** decremented |
| `advance_floor()` | burns pending OTP blocks and re-checks the floor |

Accessors: `committed_index()`, `generation()`, `floor()`, `has_reservation()`,
`reserved_index()`, `auth_path()`, `recoveries()`, `burned_reservations()`.

`ReservationToken` is move-only; moving invalidates the source. It carries
`index`, `generation`, `is_valid()` and `invalidate()`.

## 5. Reserve-before-sign

1. `reserve()` durably writes `index = i + 1, reserved = i` to the inactive
   slot, syncs and reads back (MAC + CRC + fields). Only then is a token for
   leaf `i` returned.
2. The caller signs leaf `i`.
3. `commit(token, auth_path)` records the new auth path and clears the
   reservation.
4. If anything fails, `abort()` burns the reservation; a reboot does the same
   automatically.

The invariant the tests check: across a power loss at any NVM mutation point, a
leaf that was handed out is never handed out again. Recovery may only move the
index forward.

## 6. Recovery

`initialize()` selects the valid record with the highest generation (slot A
wins a tie) and then:

| Situation after reboot | Action | Counters |
| --- | --- | --- |
| best record is **not committed** (durable reserve, no commit) | the leaf may have been signed: rewrite the other slot as committed with the current index, no reservation, empty auth path; keep the advanced index | `recoveries_++`, `burned_++` |
| best record is committed and the **other slot is invalid but not erased** | a torn write may have been a reserve: rewrite the other slot as committed with `index + 1` and the current auth path; advance index by one | `recoveries_++`, `burned_++` |
| best record is committed and the other slot is erased or valid | nothing | |
| no valid record | `kNotInitialized` | |
| best index below the OTP floor | `kRollback` | |

## 7. Torn-write and power-loss table

| Failure point | What the store may contain | Recovery | Test evidence |
| --- | --- | --- | --- |
| before reserve write | both committed, old index | old index may be reused (no token was issued) | power-loss matrix |
| during reserve write | one torn slot, one committed slot | torn slot rejected; a leaf is burned and index advances | torn-slot test: index 101 -> 102 |
| after reserve, before sign | newest slot reserved | reservation burned, index stays advanced | reservation-burn test: provision 10 -> index 11 |
| during sign | newest slot reserved | same: leaf burned | matrix |
| after sign, before commit | newest slot reserved | same: leaf burned | matrix |
| during commit write | newest slot torn, older reserved or committed | highest valid generation wins; possibly-signed leaf burned | matrix |
| after commit, before floor burn | committed record, floor lags | floor catches up at next `advance_floor`; rollback window is bounded by the block | OTP floor test |
| during OTP burn | some bits burned | re-read floor; if index is below it, `kRollback` (fail closed) | not simulated in the tests |

The power-loss matrix test injects a failure at each of the first 12 mutating
NVM operations of initialize/reserve/commit and asserts after reboot that the
recovered `committed_index()` is at least `issued_leaf + 1` and that the next
reservation is at least that high too.

## 8. Worked example

Produced by the implementation with the deterministic test MAC from
`tests/unit/test_nvm_journal.cpp` (not HMAC-SHA-256):

After `provision(10)`, slot 0 is:

```text
4C 4E 52 4A   magic, little-endian
01 00         version 1
01 00         flags = committed (bytes 6-7)
01 00 00 00   generation 1
0A 00 00 00   index = 10
FF FF FF FF   no reservation
00 00 00 00   auth length 0
00 ... 00     auth path (320 bytes)
4B ... 8C     MAC (32 bytes)
69 64 09 2E   CRC-32C
00 00 00 00   padding
```

After `reserve()`, slot 1 is:

```text
4C 4E 52 4A   magic
01 00         version
02 00         flags = reserved
02 00 00 00   generation 2
0B 00 00 00   index = 11
0A 00 00 00   reserved = 10
00 00 00 00   auth length 0
...
```

After `commit(token, {01 02 03 04})`, slot 1 is:

```text
4C 4E 52 4A   magic
01 00         version
01 00         flags = committed
03 00 00 00   generation 3
0B 00 00 00   index = 11
FF FF FF FF   no reservation
04 00 00 00   auth length 4
01 02 03 04   auth path
...
```

A reboot then reports `committed_index() == 11` and `generation() == 3`.

## 9. Error codes

| Error | Meaning here |
| --- | --- |
| `kInvalidArgument` | MAC key handle 0 |
| `kOutOfRange` | MAC key handle beyond the slot table; OTP word out of range |
| `kInvalidState` | operation before initialize; second initialize or provision; reservation already outstanding; key slot not active; token stale |
| `kNotInitialized` | both slots invalid (blank journal needs provisioning) |
| `kRollback` | journal index below the OTP floor; provisioning below the floor |
| `kIntegrityFailed` | write read-back mismatch (a CRC/MAC/field mismatch on read is treated as an invalid record instead) |
| `kInvalidLength` | auth path longer than 320 bytes |

NVM and OTP driver errors are propagated unchanged.

## 10. Relationship to the requirements document

`docs/FIRMWARE_REQUIREMENTS.md` section 3 describes the design intent. Where it
differs from the code, this document follows the code:

| Topic | Requirements document | Implementation |
| --- | --- | --- |
| Header | 16 bytes: magic, version, algorithm, levels | 24 bytes: magic, version, flags, generation, index, reserved, auth length |
| Counters | `u64` generation/index/reserved | `u32` |
| Auth path | `<= 640` bytes | fixed 320-byte field |
| MAC | HMAC-SHA-256 over all preceding bytes | injected `IJournalMac`, 32 bytes, over header + auth path |
| States | Idle -> Reserved -> Signed -> Committed | no separate Signed state; commit performs the transition |
| Floor | OTP block floor | OTP block floor, 1024 leaves per block |

The `JournalHandoff` policy wrapper (`include/pqfw/boot/journal_handoff.hpp`)
adds redundant, CFI-chained comparison around reserve/sign/commit; it is
outside this document's scope.

## 11. Security rules

- A leaf index is durably written before it is handed out, and the token is the only way to commit it.
- A reserved leaf is never reused, even if the signature never happened.
- A replayed journal is rejected by the OTP floor.
- The MAC binds the record to a key held in a key slot; the journal never sees key bytes.
- MAC comparison is constant-time.
- The newest state is always the higher generation; a torn write can only lose the newest operation, never resurrect a leaf.
- Recovery always moves forward and never resets the index to zero.

## 12. Non-claims

- Only the host simulation NVM/OTP models were exercised. No flash, eFuse or
  real power loss was tested.
- The test MAC is not cryptography; production HMAC-SHA-256 binding is
  described but not implemented in this tree.
- The OTP floor does not prevent rollback inside the unflushed 1024-leaf
  window; that is the documented trade-off.
- OTP wear, write endurance, and the exact OTP layout on silicon are not
  modelled.
- The `Signed` intermediate state of the design document is not implemented.
- No FIPS 140-3, CC, EUCC or MISRA compliance is claimed.
