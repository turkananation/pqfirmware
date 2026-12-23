# Stateful tree storage for LMS, XMSS and HSS

Status: **design plan.** Host simulation only. No hardware has been tested, no
power-loss campaign has run on silicon, and no FIPS 140-3, CC, EUCC or MISRA
compliance is claimed. Everything marked *(measured)* was read from a source
file or produced by a command in this session; everything marked *(proposal)*
is a design choice of this document, not an existing fact.

Citation conventions: `path:line` is a source line range; `path §N` is a
document section; *(measured, this host)* is a command run in this session.

## 0. Source map

| Source | What it establishes here |
| --- | --- |
| `pqfirmware/docs/FIRMWARE_REQUIREMENTS.md` §3 | Requirements FR-STS-01..12, storage tiers, size arithmetic, traversal table, journal layout, reserve protocol, floor |
| `pqfirmware/docs/MEMORY_MAP.md` | Linker regions (CSP 16 KiB), MMIO window, ABI-additive rule |
| `pqfirmware/include/pqfw/crypto/nvm_journal.hpp`, `src/crypto/nvm_journal.cpp` | The implemented two-slot journal, OTP block floor, recovery |
| `pqfirmware/include/pqfw/crypto/state_store_lms.hpp`, `src/crypto/state_store_lms.cpp` | The earlier 16-byte LMS index record |
| `pqfirmware/include/pqfw/boot/journal_handoff.hpp`, `src/boot/journal_handoff.cpp` | Reserve → guarded compare → sign → commit |
| `pqfirmware/include/pqfw/hal/i_nvm.hpp`, `i_otp.hpp` | NVM and one-way OTP contracts |
| `pqfirmware/bsp/sim_host/sim_nvm.hpp`, `sim_otp.hpp` | Host NVM (8 KiB) and OTP (512 words) models |
| `pqcore/crates/algos/pqcore-lms/src/{state,traversal,lms,params}.rs` | PQCore LMS/HSS journal, auth-path cache, tree cache |
| `pqcore/crates/algos/pqcore-xmss/src/{state,traversal,tree}.rs` | PQCore XMSS/XMSS^MT journal and traversal |
| `pqcore/crates/core/pqcore-abi/src/reservation.rs` | The reservation-token authority protocol |
| `pqcore/docs/planning/LMS_XMSS.md` | State discipline, BDS memory, failure modes, commit points CP0-CP9 |
| `pqforge_hal/register_schema.toml` | OTP/eFuse array location and size |

## 1. What is state, and what only looks like state

PQCore states the distinction: "The irrecoverable state of a stateful HBS key is
the index vector. Tree contents and authentication paths are recomputable from
the key seeds" (`pqcore/crates/algos/pqcore-lms/src/state.rs:1-8`). XMSS has the
same rule (`pqcore/crates/algos/pqcore-xmss/src/state.rs:1-10`).

| Item | Irrecoverable? | Where it must live | Why |
| --- | --- | --- | --- |
| Leaf index / HSS index vector | **Yes** | OTP floor + authenticated NVM journal + hardware monotonic counter (target) | Reuse forges the key; restoring an old copy is the attack (`FIRMWARE_REQUIREMENTS.md` §3.1, `pqcore/.../reservation.rs:1-43`) |
| Generation counter | Yes, for rollback detection | Same journal record | The loader takes the highest valid generation (`nvm_journal.cpp:278-291`) |
| Authentication path | No (recomputable), but expensive | Journal slot or node store | Avoids `O(2^h)` work per signature (`pqcore/.../pqcore-lms/src/traversal.rs:1-8`) |
| BDS / fractal traversal state | No, but expensive and index-dependent | Same authenticated region as the index | Must be updated atomically with the index (`LMS_XMSS.md` §5.2) |
| Static seeds (`SEED`, `S_XMSS`, `SK_PRF`), tree identifier `I` | **Yes** | CSP region / key vault, never NVM plaintext | Secret key material (`LMS_XMSS.md` §9.2) |
| Public root, public seed | No | Anywhere | Public key material |
| Journal MAC key | **Yes** | Key vault slot, device-bound | Integrity and device binding of the journal (`nvm_journal.hpp:18-24`) |

The design consequence: the index is the security-critical part and the tree is
"merely expensive" (`FIRMWARE_REQUIREMENTS.md` §3.1). Every layout below keeps
the index small, redundant and outside the tree store.

## 2. Storage tiers

The tier model is fixed by `FIRMWARE_REQUIREMENTS.md` §3.2 (lines 125-133):

| Tier | Contents | Lifetime | Implementation today |
| --- | --- | --- | --- |
| OTP/eFuse | device root key (or PUF helper), initial index floor, lifecycle, SVN | permanent | `hal::IOtp` (`i_otp.hpp:15-30`); `SimOtp` 512 words (`sim_otp.hpp:19`); 2048-byte OTP array in the reserved window (`register_schema.toml:364-371`) |
| Secure NVM | authenticated journal (index, reserved, auth path, generation) | per signature | `hal::INvm` (`i_nvm.hpp:17-35`); `NvmJournal` (`nvm_journal.hpp:97-185`); `SimNvm` 8192 B (`sim_nvm.hpp:21`) |
| CSP SRAM | hot secret seeds, PRF keys, MAC key, DRBG state | per boot | 16 KiB `.csp_ram` linker region (`MEMORY_MAP.md:9-16`, `config.hpp:27-28`) |
| External bulk NVM | full tree nodes for large heights | long-lived | **Not implemented.** `LmsStateStore`/`NvmJournal` only have the flat `INvm` interface |
| ATE/host | provisioning records, public keys | manufacturing | PQFoundry ceremony (`pqfoundry/docs/architecture.md:44-56`) |

Measured host-model capacities that bound any layout today:

- `SimNvm::kCapacity = 8192` bytes (`sim_nvm.hpp:21`). Two v1 journal slots are
  768 B; the rest is available for a small node store or A/B metadata.
- `SimOtp::kWords = 512` (`sim_otp.hpp:19`), i.e. 2048 bytes, identical to the
  schema's OTP region size (`register_schema.toml:364-371`).
- The MMIO key vault in the host BSP holds **4 slots × 8 words** (32 bytes each)
  (`bsp/sim_host/sim_mmio.hpp:43-44`), while `KeySlotTable` can hold
  `kMaxKeySlots = 8` handles (`config.hpp:47`). The two counts disagree; see
  `KEY_MANAGEMENT.md` §4.2.

## 3. Size arithmetic

`n` is the hash output length (32 for SHA-256/SHAKE256-256, 24 for the
192-bit sets; `pqcore/crates/algos/pqcore-lms/src/params.rs:31-43`,
`pqcore-xmss/src/params.rs:22-46`). A complete tree of height `h` is `2^h * n`
bytes of leaves; the full node cache is `(2^(h+1) - 1) * n`; the authentication
path is `h * n` (`FIRMWARE_REQUIREMENTS.md` §3.3, lines 135-139).

### 3.1 Single tree, `n = 32`

| `h` | Leaves `2^h` | Tree bytes `2^h*n` | Full node cache `(2^(h+1)-1)*n` | Auth path `h*n` |
| ---: | ---: | ---: | ---: | ---: |
| 5 | 32 | 1 KiB | 2,016 B | 160 B |
| 10 | 1,024 | 32 KiB | 65,504 B | 320 B |
| 15 | 32,768 | 1 MiB | 2,097,120 B | 480 B |
| 16 | 65,536 | 2 MiB | 4,194,272 B | 512 B |
| 20 | 1,048,576 | 32 MiB | 67,108,832 B | 640 B |
| 25 | 33,554,432 | 1 GiB | 2,147,483,616 B | 800 B |

### 3.2 Single tree, `n = 24` (SP 800-208 192-bit sets)

| `h` | Tree bytes | Full node cache | Auth path |
| ---: | ---: | ---: | ---: |
| 5 | 768 B | 1,512 B | 120 B |
| 10 | 24 KiB | 49,128 B | 240 B |
| 15 | 768 KiB | 1,572,840 B | 360 B |
| 16 | 1.5 MiB | 3,145,704 B | 384 B |
| 20 | 24 MiB | 50,331,624 B | 480 B |
| 25 | 768 MiB | 1,610,612,712 B | 600 B |

The `n = 16` row in `FIRMWARE_REQUIREMENTS.md:144` (`XMSS-SHAKE_20 (n=16)`,
16 MiB) is illustrative only: SP 800-208 approves `n = 32` and `n = 24`
(`pqcore-xmss/src/params.rs:22-46`), so no `n = 16` parameter set is in scope.

### 3.2.1 XMSS^MT

For `d` layers each of height `h' = h/d`, one signature carries `d`
authentication paths of `h'*n` bytes, i.e. `h*n` total. Per-layer BDS state is
kept `d` times (`LMS_XMSS.md` §5.2, lines 589-590). Approved splits are
`20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6, 60/12` (`LMS_XMSS.md:128-136`).

| Split | `h'` | Auth path total (`n=32`) | Tree bytes per layer | Full-node layers (if all cached) |
| --- | ---: | ---: | ---: | ---: |
| 20/2 | 10 | 640 B | 32 KiB | 128 KiB |
| 20/4 | 5 | 640 B | 1 KiB | 8 KiB |
| 40/8 | 5 | 1,280 B | 1 KiB | 8 KiB |
| 60/12 | 5 | 1,920 B | 1 KiB | 8 KiB |

### 3.3 HSS

Each level is an LMS tree; the index is a vector `(l1, ..., lL)`
(`FIRMWARE_REQUIREMENTS.md:153-155`; `pqcore-lms/src/state.rs:88-206`). If every
level's tree were cached, the total is `L * 2^h * n` and the total auth path is
`L * h * n`:

| HSS shape | Total leaves | Tree bytes if all levels cached | Auth paths in one signature |
| --- | ---: | ---: | ---: |
| L=2, h=5 | 2^10 = 1,024 | 2 KiB | 320 B |
| L=3, h=10 | 2^30 | 96 KiB | 960 B |
| L=5, h=20 | 2^100 | 160 MiB | 3,200 B |
| L=8, h=25 | 2^200 | 8 GiB | 6,400 B |

The `L=5, h=20` row matches `FIRMWARE_REQUIREMENTS.md:151` (160 MiB, 3,200 B).
Caching every level is not the plan: upper levels are signed rarely and their
signed child public keys must be cached once and never re-signed
(`LMS_XMSS.md` §5.3, lines 618-623). The realistic budget is one active bottom
tree plus one cached signature per level.

### 3.4 Worked examples

- **XMSS-SHA2_10_256 (h=10, n=32).** Full tree 32 KiB; one slot of the current
  firmware journal (384 B) holds the auth path (320 B) plus 64 B of metadata,
  MAC and CRC. The 32 KiB tree does not fit the 8 KiB host NVM, so the tree is
  recomputed from the seed (2^10 leaves) rather than stored.
- **XMSS-SHA2_16_256 (h=16).** Tree 2 MiB > 8 KiB host NVM. Auth path 512 B >
  the 320-byte auth field of the current journal record
  (`nvm_journal.hpp:101`). The journal must grow (proposed layout in §5.4).
- **XMSS-SHA2_20_256 (h=20).** Tree 32 MiB; auth path 640 B. BDS + external
  node store is the only workable strategy (§4).
- **HSS 5×h=20.** Index vector 5 × 20 bits = 100 bits, which does not fit the
  current `u32` journal index (`nvm_journal.hpp:127`, `172`). PQCore uses
  `[u32; 8]` (`pqcore-lms/src/state.rs:219-220`).

## 4. Traversal strategies and the per-parameter decision

The strategies in `FIRMWARE_REQUIREMENTS.md` §3.3 (lines 157-170) are:

| Strategy | SRAM / NVM | Per-signature work | Use when |
| --- | --- | --- | --- |
| Full tree cache | `2^h*n` in NVM | one leaf WOTS chain | `h <= 10` |
| Auth-path cache + subtree recompute | `h*n` + one treehash stack | recompute the changed subtree | `h <= 16`, warm cache |
| BDS (classic) | `O(h*n)` | amortized treehash | `h = 20` |
| BDS + external node store | `O(h*n)` SRAM + authenticated NVM | low CPU | `h = 20`, flash available |
| Naive treehash | `O(h*n)` | `O(2^h)` hashes per signature | never at h=20 |

What the code actually implements today:

- PQCore LMS/XMSS materialize the **full tree** only for `h <= 10`
  (`pqcore-lms/src/lms.rs:19-27`, `MAX_CACHED_HEIGHT = 10`;
  `pqcore-xmss/src/tree.rs:14`, `MAX_TREE_HEIGHT = 20` but
  `MAX_CACHED_HEIGHT` gates the cache). The LMS cache is `2047 * MAX_N` bytes
  (`lms.rs:30-33`), i.e. 65,504 B at `n = 32`.
- Above that height the auth path is recomputed deterministically from the seed
  (`pqcore-lms/src/traversal.rs:119-140`, `pqcore-xmss/src/traversal.rs:98-112`).
  The doc comment calls this "impractical" for LMS above 10
  (`traversal.rs:6-8`).
- **BDS itself is not implemented.** `pqcore-xmss/src/` has no `bds.rs`; the
  plan lists it as future work (`LMS_XMSS.md:721-737`). The BDS layout and
  memory numbers in `LMS_XMSS.md` §5.2 are targets, not measurements.
- The firmware side has no tree engine at all: `NvmJournal` stores at most a
  320-byte auth path (`nvm_journal.hpp:101`) and `LmsStateStore` stores only a
  16-byte index record (`state_store_lms.hpp:29`).

### 4.1 Decision table (proposal)

| Parameter class | Index storage | Auth path | Tree material | Rationale |
| --- | --- | --- | --- | --- |
| LMS/XMSS `h <= 10`, `n` 24/32 | Journal slot (u64 index) | In journal slot | Recompute full tree from seed; optional full-tree cache in NVM (≤ 32 KiB) | Auth path ≤ 320 B fits today's record; tree work 2^10 leaves is bounded |
| `h = 15` | Journal slot | In journal slot (480 B) | BDS `k=2` + node store, or full tree in external NVM (1 MiB) | Auth path exceeds 320 B → journal v2; full tree no longer fits on-chip |
| `h = 16` | Journal slot | Journal v2 (512 B) | BDS `k=2` + external node store (2 MiB if cached) | `FIRMWARE_REQUIREMENTS.md:167-168` |
| `h = 20` | Journal + OTP block floor + monotonic counter | Journal v2 (640 B) | BDS `k=2` + external authenticated node store; never the full tree | 32 MiB per key; open product decision (`FIRMWARE_REQUIREMENTS.md:319-327`) |
| `h = 25` | As `h = 20` | Journal v2 (800 B) | BDS + node store; tree 1 GiB is documented as impractical | `LMS_XMSS.md:981-982` |
| XMSS^MT `d > 1` | Journal (u64) | Journal v2 (`h*n` ≤ 1,920 B) | One BDS per layer; fractal scheduler later | `LMS_XMSS.md` §5.3 |
| HSS `L > 1` | Journal `u32[8]` + exhaustion flag | Journal v2 per level | Bottom tree BDS; upper trees full-cached; cached signed child keys mandatory | `pqcore-lms/src/state.rs:88-206`, `LMS_XMSS.md` §5.3 |

`k = 2` is a proposal: the PQCore plan leaves "What BDS `k` and traversal policy
is the default for each parameter set after measurement?" open
(`LMS_XMSS.md:1002-1003`). At `k=2` the retained-node count is
`2^k - k - 1 = 1` and the active treehash instances are `h - k`
(`LMS_XMSS.md:591-595`).

## 5. On-disk layouts

All layouts below are byte offsets from the start of the record. Integer
encoding differs per layout and is stated.

### 5.1 Implemented: firmware `NvmJournal` record v1 (384 bytes)

From `src/crypto/nvm_journal.cpp:14-23` and `:147-196`:

| Offset | Size | Field | Encoding | Notes |
| ---: | ---: | --- | --- | --- |
| 0 | 4 | magic | LE u32 `0x4A524E4C` ("JRNL") | `nvm_journal.hpp:99` |
| 4 | 2 | version | LE u16 = 1 | `nvm_journal.hpp:100` |
| 6 | 2 effective | flags | LE u32 written at offset 6 | bit 0 committed, bit 1 reserved (`nvm_journal.cpp:11-12, 159-160`) |
| 8 | 4 | generation | LE u32 | strictly increasing |
| 12 | 4 | index | LE u32 | next unused leaf |
| 16 | 4 | reserved | LE u32 | leaf in use or `0xFFFFFFFF` |
| 20 | 4 | auth_length | LE u32 | ≤ 320 |
| 24 | 320 | auth path | raw | `h=10, n=32` |
| 344 | 32 | MAC | HMAC-SHA-256 (interface; test MAC today) | over bytes 0..343 |
| 376 | 4 | CRC-32C | LE u32 | over bytes 0..375 |
| 380 | 4 | padding | - | record is 384 B |

**Layout finding (measured from the code):** the flags word is written at
offset 6 as four bytes, then the generation is written at offset 8 as four
bytes, so bytes 8-9 are overwritten. The reader at offset 6 therefore reads
`flags | (generation << 16)` (`nvm_journal.cpp:118-124, 159-162`); only bits
0-1 of the result are interpreted, so behaviour is correct, but the field is
effectively `u16`. Recommendation: in v2 make flags an explicit `u16` at
offset 6 and generation a `u64` at offset 8.

Two slots = **768 bytes**. `kNoReservation = 0xFFFFFFFF`
(`nvm_journal.hpp:105`), `kFloorBlockSize = 1024` (`:107`), `kMacBytes = 32`
(`:102`), `kAuthPathBytes = 320` (`:101`).

**Exhaustion finding:** `NvmJournal::reserve()` writes `leaf + 1U` with no
overflow check (`nvm_journal.cpp:377-394`), and the reader accepts
`reserved + 1U == index` with `u32` wraparound (`:135-138`). At
`leaf = 0xFFFFFFFF` the journal would wrap to index 0 and still validate.
`LmsStateStore` does guard this (`state_store_lms.cpp:95-98`, `kOverflow`),
and FR-STS-11 requires exhaustion before the last leaf
(`FIRMWARE_REQUIREMENTS.md:87`). Recommendation: add the same guard to
`NvmJournal` (and to the v2 index vector).

### 5.2 Implemented: `LmsStateStore` record (16 bytes)

From `src/crypto/state_store_lms.cpp:12-16, 25-65` (big-endian):

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 4 | magic `0x4C4D5353` ("LMSS") |
| 4 | 4 | committed index |
| 8 | 4 | `~committed` (redundant inverted copy) |
| 12 | 4 | CRC-32C over bytes 0..11 |

An erased record is a fresh store; any other invalid record retires the key
slot (`state_store_lms.cpp:34-43`). The header says the journal supersedes its
durability role but not its API (`POST_BOOT_IMPLEMENTATION.md:169`).

### 5.3 Implemented: PQCore journals

**LMS/HSS** (`pqcore-lms/src/state.rs:32-40, 237-260`): 931 bytes =
`magic[8] "PQC-HBS1" | version u16 | params u32 | key_id[32] | generation u64 |
levels u8 (bit7 = exhausted) | index[8]×u32 | auth_leaf u32 | auth_tree u64 |
auth[800] | tag[32]`. The 800-byte auth path is the `h=25, n=32` maximum
(`traversal.rs:17-18`).

**XMSS** (`pqcore-xmss/src/state.rs:27-34, 188-209`): 747 bytes =
`magic[8] "PQC-XMS1" | version u16 | params u32 | key_id[32] | generation u64 |
index u64 | exhausted u8 | auth_leaf u32 | auth_tree u64 | auth[640] | tag[32]`.
The 640-byte auth path is `h'=20, n=32` (`traversal.rs:17-18`).

Both tags are HMAC-SHA-256 over everything before the tag
(`pqcore-lms/src/state.rs:237-260`), and both journals are one-slot
compare-and-swap over a `StateStore` (`StateStore::advance(expected, next)`,
`pqcore-types/src/traits.rs:129-143`), not two-slot.

### 5.4 Implemented: OTP floor

`NvmJournal` uses 32 OTP words starting at a caller-provided `otp_word_base`
(`nvm_journal.hpp:109-111`). One bit per 1024 leaves
(`nvm_journal.cpp:198-218`): 32 words = 1024 bits = 1024 blocks = 1,048,576
leaves (the comment at `nvm_journal.cpp:201` says exactly this). The floor value
is `(highest_burned_block + 1) * 1024`.

Capacity limits of this scheme, derived from the schema and code:

| Resource | Size | Leaves representable at 1024/bit |
| --- | ---: | ---: |
| OTP used by one floor today | 32 words = 128 B | 1 Mi (h=20 exactly) |
| Whole OTP window | 2048 B (512 words) | 16 Mi (h=24) if every word were floor |
| One `h=25` tree | 2^25 leaves | Needs 32,768 bits = 4 KiB OTP, twice the window |

So the 1024-leaf block is a **security parameter** that must be chosen per
parameter set: at `h=25` it would have to be ≥ 2048 just to fit the OTP window,
and the OTP also holds the lifecycle words (`device_lifecycle.hpp:50-52`), the
SVN counter (`anti_rollback.hpp:27`) and the root. For HSS the leaves number up
to 2^200 and a bit-per-block floor cannot represent them at all; the floor must
become a coarse per-level certificate and exactness must come from the
hardware monotonic counter.

### 5.5 Proposal: `NvmJournal` record v2 (1,024 bytes per slot)

The v1 record cannot hold an HSS index vector, an auth path above 320 B, an
exhaustion flag or a per-key identifier. Proposed v2 keeps the two-slot,
MAC-then-CRC discipline and the reserve-before-sign protocol, and adds only
what the parameter table needs:

| Offset | Size | Field | Encoding | Notes |
| ---: | ---: | --- | --- | --- |
| 0 | 4 | magic | LE u32 `"J2KL"` | new magic forces explicit migration |
| 4 | 2 | version | LE u16 = 2 | v1 records are rejected, not misread |
| 6 | 2 | flags | LE u16 | bit0 committed, bit1 reserved, bit2 exhausted |
| 8 | 2 | params_id | LE u16 | 1 = LMS/HSS, 2 = XMSS |
| 10 | 1 | levels | u8 | HSS levels, 1 for XMSS |
| 11 | 1 | reserved | - | must be zero |
| 12 | 8 | generation | LE u64 | strictly increasing |
| 20 | 32 | index vector | 8 × LE u32 | XMSS uses `index[0]` as u64 halves; HSS lexicographic, level 0 most significant |
| 52 | 8 | epoch | LE u64 | ceremony epoch, mirrors `ReservationSnapshot` (`reservation.rs:48-78`) |
| 60 | 2 | auth_length | LE u16 | ≤ 800 |
| 62 | 2 | reserved | - | must be zero |
| 64 | 800 | auth path | raw | `h*n`, zero-padded |
| 864 | 32 | MAC | HMAC-SHA-256 | over bytes 0..863, device-bound key in a key slot |
| 896 | 4 | CRC-32C | LE u32 | over bytes 0..895 |
| 900 | 124 | padding | 0x00 | 1,024-byte slot boundary |

Two slots = 2 KiB per key. This matches the `FIRMWARE_REQUIREMENTS.md:186-189`
estimate ("under 2 KiB") and the v2 index capacity needed by
`pqcore-lms/src/state.rs:88-206`. The MAC key remains a `KeySlotTable` handle
and the journal refuses to operate without an active slot
(`nvm_journal.hpp:22-24`).

### 5.6 Proposal: external node store page

Authenticated page for BDS stacks, full small trees and cached child keys.
4 KiB is chosen because it is the smallest common flash erase sector and
matches the MMIO window granularity; the real device page size is **not
specified in the source**.

| Offset | Size | Field | Notes |
| ---: | ---: | --- | --- |
| 0 | 4 | magic `"NODE"` | |
| 4 | 2 | version = 1 | |
| 6 | 2 | flags | bit0 = last page of a batch |
| 8 | 8 | generation | page sequence, monotonic per region |
| 16 | 4 | key_id | which stateful key |
| 20 | 8 | tree | LMS tree number / XMSS layer-tree |
| 28 | 1 | level | tree level of the first node |
| 29 | 1 | count | nodes in this page (≤ 125 at `n=32`, ≤ 167 at `n=24`) |
| 30 | 2 | reserved | zero |
| 32 | 4 | first_node | node number within the level |
| 36 | 4 | payload_len | bytes |
| 40 | 32 | MAC | HMAC-SHA-256 over bytes 0..39 and the payload bytes 80..(80+payload_len) |
| 72 | 4 | CRC-32C | over bytes 0..71 and the payload bytes 80..(80+payload_len) |
| 76 | 4 | padding | |
| 80 | 4,016 | node payload | `count * n` nodes, zero-padded |

Read amplification: one node (`n` = 24 or 32 bytes) costs one 4 KiB page read,
i.e. **128x-170x**. A 256-byte page would reduce that to 8x-10x; the choice
belongs to the NVM owner. Writing a single updated auth-path node per signature
would erase a whole sector each time, so the node store must be an append-only
log with batch commit (write a page with `generation+1`, then update the journal
pointer) and periodic compaction.

### 5.7 Region map (proposal)

A single fixed partition keeps every offset compile-time constant, matching the
no-heap, fixed-capacity style of the firmware (`config.hpp:44-59`):

| Region | Offset | Size | Contents |
| --- | ---: | ---: | --- |
| R0 | 0x0000 | 0x0400 | A/B update metadata (2 × 140 B) + boot state |
| R1 | 0x0400 | 0x0800 | Journal key 0 (two 1,024-byte slots) |
| R2 | 0x0C00 | 0x0800 | Journal key 1 |
| R3 | 0x1400 | 0x0800 | Journal key 2 |
| R4 | 0x1C00 | 0x0800 | Journal key 3 |
| R5 | 0x2400 | 0x1C00 | Node store, key 0 (7 pages of 1 KiB or 1 page of 4 KiB + spare) |

This fits in `SimNvm`'s 8,192 bytes only for a subset: two v2 journal regions
(2 × 2 KiB) plus a small node store fit; four keys and a node store do not.
The production part needs external NVM, which is exactly the open decision at
`FIRMWARE_REQUIREMENTS.md:319-327` item 3.

## 6. Wear, atomicity and power-loss recovery

### 6.1 Write amplification and wear

| Operation | NVM traffic today | OTP traffic today |
| --- | ---: | --- |
| `provision()` | 1 slot write (384 B) + read-back | up to 1 bit per 1024 leaves |
| `reserve()` | 1 slot write (384 B) + sync + read-back | 0 |
| `commit()` | 1 slot write (384 B) + sync + read-back | `advance_floor` reads 32 words; burns bits when a block boundary is crossed |
| `abort()` | 1 slot write (384 B) + read-back | 0 |

So one signature costs **2 slot writes (768 B), 2 syncs, 2 read-backs and 32
OTP word reads**, plus one OTP bit per 1024 signatures
(`nvm_journal.cpp:254-333, 377-428`). If both slots share one flash sector, that
is two erase/program cycles per signature. Endurance numbers are **not
specified in the source**; signatures-until-wear-out is
`endurance_cycles / 2` for that sector. The OTP floor bit rate is 1 bit per 1024
signatures, so a 1,024-bit floor survives 1 Mi leaves by construction.

### 6.2 Journal state machine (implemented)

`nvm_journal.hpp:6-20` documents `Idle -> Reserved -> Committed`, with abort
burning the reservation. The implementation makes "reserved" and "committed"
the two flag states of a slot, and generation the tie-breaker
(`nvm_journal.cpp:130-144, 278-291`).

```text
        provision()
  BLANK ---------> COMMITTED(i, gen=g, no reservation)
                       |  reserve(): write INACTIVE slot
                       |             (reserved=i, index=i+1, gen=g+1)
                       v
                   RESERVED(i+1, reserved=i)
                       |  commit(token, auth): rewrite ACTIVE slot
                       |             (committed, index=i+1, gen=g+2)
                       v
                   COMMITTED(i+1)

  any crash: next initialize() takes the highest valid generation and,
  if it was a RESERVED record, commits it forward (burn) -- never reuses i.
```

### 6.3 Power-loss recovery table

The requirement's matrix (`FIRMWARE_REQUIREMENTS.md:203-212`) and what the code
does:

| Crash point | Requirement action | Implementation (`nvm_journal.cpp`) |
| --- | --- | --- |
| before reserve write | old index; `i` may be reused | old slot unchanged; `initialize` loads it (`:278-291`) |
| during reserve write | torn slot rejected by MAC; retry | `read_slot` rejects magic/CRC/MAC (`:86-117`); if other slot torn, `initialize` burns one and rewrites (`:307-330`) |
| after reserve, before sign | burn `i`; advance | `initialize` sees non-committed best, commits `index_` forward and counts `recoveries_`, `burned_` (`:294-306`) |
| during sign | burn `i` | same path |
| after sign, before commit | burn `i`; recompute cache | same path; auth path from the reserved record is kept |
| during commit | reject torn slot; previous committed + burned | best valid slot wins; torn other slot burns one more (`:307-330`) |
| OTP floor ahead of journal | reject as rollback | `index_ < floor_` → `kRollback` (`:283-285`, `:248-250`) |

CP0-CP9 from the PQCore plan (`LMS_XMSS.md` §8.10, lines 1202-1222) map onto
this as: CP0-CP2 = before reserve (retry), CP3-CP4 = torn reserve (burn),
CP5-CP6 = durable reserve (burn), CP7-CP8 = signed-not-committed (burn),
CP9 = committed. The firmware tests exercise the NVM mutation points
(`tests/unit/test_nvm_journal.cpp`, recorded in
`POST_BOOT_IMPLEMENTATION.md:155-160`).

### 6.4 Recovery states in words

After reset the journal can be in exactly one of:

1. **Clean committed** - both slots valid, newest committed, no reservation.
2. **Reservation pending** - newest record reserved: burn and continue.
3. **Torn other slot** - newest committed, other slot not erased but invalid:
   burn one and rewrite.
4. **Floor ahead** - OTP floor > journal index: refuse (`kRollback`); the key is
   unusable without operator action.
5. **Blank** - both slots erased: requires `provision()`.
6. **Lost** - both invalid but not erased: `kNotInitialized`; KeySlot stays
   usable but the key must be retired by policy.

## 7. Read/write amplification and latency budgets

### 7.1 I/O counts (measured from code, not simulated timing)

| Path | NVM read | NVM write | sync | OTP read | OTP burn |
| --- | ---: | ---: | ---: | ---: | ---: |
| `initialize()` | 2 slots (768 B) + raw torn slot (384 B) | 0-1 slot | 0-1 | 32 words | 0 |
| `reserve()` | 0 (state in RAM) + read-back 384 B | 384 B | 1 | 0 | 0 |
| `commit()` | read-back 384 B | 384 B | 1 | 32 words | 0-1 bit |
| `abort()` | read-back 384 B | 384 B | 1 | 0 | 0 |

### 7.2 Hash work (arithmetic, not measured)

Per leaf at `n=32`:

- LMS `w=8`: LM-OTS chain `p*(2^w-1) = 34*255 = 8,670` hashes plus `h` tree
  hashes; `w=4`: `67*15 = 1,005`.
- XMSS WOTS+ `w=16`, `len=67`: worst case `67*15 = 1,005` chain hashes plus
  L-tree (~66) plus `h'` tree hashes. Average chain steps are half the maximum.

Initial tree generation is `2^h` leaves: at `h=20` with XMSS that is
`1,048,576 × ~1,071 ≈ 1.1e9` hashes. At an assumed sustained 1 hash/cycle and
48 MHz (the clock constraint used in `FIRMWARE_REQUIREMENTS.md:336-341`) that
is about **23 seconds**; the number is arithmetic under stated assumptions,
not a measurement. BDS reduces steady-state signing to about one leaf per
signature (`LMS_XMSS.md` §5.2), i.e. ~1,071 hashes plus scheduling.

### 7.3 Latency budget (proposal, to be measured)

| Operation | Target | Basis |
| --- | --- | --- |
| `reserve` + `commit` on NVM | ≤ 2 ms | 768 B write + 768 B read + 2 syncs at an assumed 1 MB/s effective NVM |
| OTP floor read (32 words) | ≤ 100 µs | 32 synchronous OTP reads at an assumed 3 µs each |
| One signature at h=10 with cached tree | ≤ 10 ms | one leaf (~1,000-8,700 hashes) + journal |
| One signature at h=20 with BDS warm | ≤ 50 ms | one leaf + BDS scheduling |
| First signature at h=20 (cold) | ≤ 60 s | initial tree 1.1e9 hashes at 48 MHz |
| Key provisioning (PQFoundry) | minutes | key generation + ceremony |

Every number in the `Target` column is a proposal derived from the stated
assumption; none is measured.

## 8. What must be in hardware versus firmware

| Function | Where | Why | Source |
| --- | --- | --- | --- |
| Monotonic floor (exact) | **Hardware** counter in a separate security domain | Software cannot resist rollback of its own storage | `FIRMWARE_REQUIREMENTS.md:214-229`, `LMS_XMSS.md` §8.3-8.4 |
| OTP block floor | Hardware OTP + firmware policy | OTP is one-way hardware; policy is firmware | `nvm_journal.cpp:198-252` |
| Index comparator | Hardware, redundant + FI-guarded | A single fault on a compare can sign a stale leaf | `FIRMWARE_REQUIREMENTS.md:251-255`, `journal_handoff.cpp:28-78` |
| Key slots and zeroize | Hardware vault + firmware table | Secrets must not cross into general RAM | `key_slot_table.hpp:4-8`, `register_schema.toml:265-295` |
| Journal MAC | Hardware HMAC engine | Key never leaves the vault | `nvm_journal.hpp:38-55` |
| Auth-path cache | Hardware SRAM | Fast, zeroized on tamper | `FIRMWARE_REQUIREMENTS.md:241-247` |
| Journal record encode/decode and recovery policy | Firmware | Policy, testable in host sim | `nvm_journal.cpp` |
| HSS index vector and per-level exhaustion | Firmware (hardware mirrors the floor) | 256-bit carry logic | `pqcore-lms/src/state.rs:88-206` |
| Traversal scheduling (BDS/fractal) | Firmware, hash batches to accelerator | Index-dependent scheduling | `LMS_XMSS.md` §5.2-5.3 |
| Tree node hashing | Accelerator (Keccak/SHA-256) | Bulk work | `pqcore/docs/hw/KERNEL_SPEC.md` |
| Tamper detection | Hardware sensors; firmware response | Analog vs policy | `i_tamper.hpp:13-20`, `register_schema.toml:154-161` |

## 9. Open questions for the owner

1. **Floor mechanism.** Hardware monotonic counter (best), OTP block floor
   (current), or both? If OTP only, what block size per parameter set? The
   requirement explicitly leaves this open (`FIRMWARE_REQUIREMENTS.md:319-327`
   item 1).
2. **Supported parameter sets.** Which of the 20 LMS trees, 12 XMSS and 32
   XMSS^MT sets are product-supported? `h=20` and `h=25` need external NVM or
   BDS and are the ones that need a product decision (`:319-327` item 2).
3. **Node store location.** On-chip NVM or external flash? External flash adds
   a bus driver and a DMA path that do not exist today (`:319-327` item 3).
4. **BDS `k` default per set** - open in PQCore too (`LMS_XMSS.md:1002-1003`).
5. **Journal v2 migration.** The proposed v2 magic means v1 records must be
   migrated or refused. Which is the provisioning policy?
6. **NVM endurance and page size.** Not specified anywhere in the source;
   needed before wear and write-amplification budgets can be closed.
7. **Exhaustion policy.** Terminal state with no recovery, or a re-key
   ceremony? FR-STS-11 requires a terminal state but not what it does.

## 10. Non-claims

No hardware has been tested. No power-loss campaign has run on a real device.
No constant-time property is claimed for firmware traversal (PQCore owns the CT
evidence). No FIPS 140-3, CC, EUCC or MISRA compliance is claimed. The BDS
memory figures are targets from the PQCore plan, not measurements, and BDS is
not implemented in either repository today.
