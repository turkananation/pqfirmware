# Stateful tree storage for LMS, XMSS and HSS

Status: **design plan.** Host simulation only. No hardware has been tested, no
power-loss campaign has run on silicon, and no FIPS 140-3, CC, EUCC or MISRA
compliance is claimed. Everything marked *(measured)* was read from a source
file or produced by a command in this session; everything marked *(locked)* is
an owner decision recorded on 2026-12-23; everything marked *(proposal)* is a
design choice of this document, not an existing fact.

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

## 0.1 Locked decisions (2026-12-23)

The owner locked the decisions below. They are normative for this document:
where a later section describes an older idea, the locked row wins.

| # | Locked decision | Consequence in this design | Closes |
| ---: | --- | --- | --- |
| 1 | OTP block floor **and** hardware monotonic counter; effective floor = max of both; the AON counter is never cleared by a zeroize reset | Floor is exact when the counter exists and never worse than OTP; the counter is held by a tamper-resistant secure element (R2-11) and survives every zeroize reset | Old §9 Q1 |
| 2 | OTP block size is a per-parameter-set policy recorded in key metadata, not one global constant | Journal header carries `floor_block_log2`; `kFloorBlockSize` becomes a default, not the policy | Old §9 Q1 (block size) |
| 3 | All SP 800-208 sets are supported for signing, which requires the external node store and BDS for `h = 20/25` | BDS + node store are mandatory, not optional; `h = 25` is supported, not "impractical" | Old §9 Q2 |
| 4 | Node store uses both media by height: on-chip NVM for small trees, authenticated external NVM for large trees | One `INvm`-like interface with two backends and a height threshold | Old §9 Q3 |
| 5 | BDS traversal default `k = 4` | Retained nodes `2^4-4-1 = 11`; active treehash instances `h-4`; state grows by `11n` over `k=0` | Old §9 Q4 |
| 6 | Journal format is **v1** with the expanded layout (nothing has been released); no v2 and no migration tooling | Magic and version stay `JRNL`/1; the 384-byte layout is superseded in place; host fixtures are regenerated | Old §9 Q5 |
| 7 | NVM: 4 KiB pages, ≥ 100k erase cycles, atomic page writes, journal region ≥ 64 pages for wear leveling | Region map is page-based; wear budget is computed over 64 pages; the host model is too small | Old §9 Q6 |
| 8 | Exhaustion: the device latches it, proposes a re-key, and only a ceremony approval allows further signing | Exhausted is a latched state with a REKEY opcode, not a silent wrap | Old §9 Q7 |
| 9 | Root of trust: PUF-derived root with OTP helper data; OTP-stored root as fallback | Two root paths with an explicit priority | Old KEY_MANAGEMENT Q1 |
| 10 | KEK KDF: HKDF-SHA-256 with explicit purpose labels | Every key derivation has a label | Old KEY_MANAGEMENT Q2 |
| 11 | Vault geometry: one schema-generated geometry, 8 firmware slots of 64-byte wrapped keys mirrored by 8 hardware vault slots | The 8-vs-4 mismatch is gone; 64 B per slot | Old KEY_MANAGEMENT Q3 |
| 12 | Attestation key: per-device key derived from the root and certified by the manufacturer chain | Attestation key is derived, not separately provisioned | Old KEY_MANAGEMENT Q4 |
| 13 | Session keys: ephemeral per transport session, bound to the device root, discarded on close | No long-term session key | Old KEY_MANAGEMENT Q5 |
| 14 | Key backup: quorum-wrapped backup in PQFoundry custody records (custodian quorum) | Custody, split knowledge and audit become requirements; see the SP 800-208 tension below | Old KEY_MANAGEMENT Q6 |
| 15 | SSE register block approved, including SSE-owned journal DMA, BDS state and descriptor opcodes 0x0100-0x0130 | The SSE is the highest-value fault target; its FI countermeasures and access control are mandatory | HARDWARE_INTEGRATION §9 |

Details that follow from the locked rows and are still implementation choices
are marked *(proposal)* in place.

### 0.1.1 Round 2 (2026-12-23)

The owner locked a second round. Entries are numbered `R2-n` to avoid colliding
with the first table; decisions not listed here are recorded in
`KEY_MANAGEMENT.md` §0.1.

| Id | Locked decision | Consequence here | Closes |
| ---: | --- | --- | --- |
| R2-1 | Journal arena: one shared physical arena with per-key quotas and wear accounting | The ≥ 64-page arena is shared (not per key); a directory maps each key's logical slots to physical pages and tracks quota and wear per key | §9 Q1 |
| R2-2 | Host NVM model: keep the 8 KiB `SimNvm` and add a page/wear decorator (4 KiB pages, erase cycles, atomic writes) | Tests keep the existing model behind a decorator; no model enlargement is needed | §9 Q2 |
| R2-3 | OTP budget per set is computed from height and block size, capped at 256 bytes per key, and recorded at provisioning | The floor bits per key are finite; the sum over keys plus root/lifecycle must fit the 2048-byte OTP window | §9 Q3 |
| R2-4 | Re-key is authorized and provisioned by a PQFoundry custody ceremony | An exhausted device cannot re-key itself | §9 Q4 |
| R2-5 | An exhausted key is retained verify-only after re-key | Public verification material survives; signing stops | §9 Q4 |
| R2-6 | External node store: firmware HAL driver first, SSE DMA later | The HAL driver phase precedes the SSE node-DMA phase | (new) |
| R2-7 | Attestation key is stateful LMS/XMSS | Its index needs its own journaling, rollback protection, exhaustion/re-key handling, and certificate storage/revocation must be defined | §9 Q6 |
| R2-8 | Full SSE fault-injection evaluation (analysis, simulation, then silicon glitch/laser where available) before any production key enters the SSE | A hard gate before production keys; the silicon part is hardware-blocked | §9 Q7 |
| R2-11 | The monotonic counter is held in a tamper-resistant secure element; no battery-backed AON counter | Counter retention is the secure element's job; the AON domain keeps tamper/OTP only | §9 (counter retention) |
| R2-13 | PUF fallback is a one-way switch to the OTP root after a provisioning flag or repeated unstable boots | The fallback is irreversible | - |

## 1. What is state, and what only looks like state

PQCore states the distinction: "The irrecoverable state of a stateful HBS key is
the index vector. Tree contents and authentication paths are recomputable from
the key seeds" (`pqcore/crates/algos/pqcore-lms/src/state.rs:1-8`). XMSS has the
same rule (`pqcore/crates/algos/pqcore-xmss/src/state.rs:1-10`).

| Item | Irrecoverable? | Where it must live | Why |
| --- | --- | --- | --- |
| Leaf index / HSS index vector | **Yes** | OTP floor + hardware monotonic counter + authenticated NVM journal | Reuse forges the key; restoring an old copy is the attack (`FIRMWARE_REQUIREMENTS.md` §3.1, `pqcore/.../reservation.rs:1-43`) |
| Generation counter | Yes, for rollback detection | Same journal record | The loader takes the highest valid generation (`nvm_journal.cpp:278-291`) |
| Authentication path | No (recomputable), but expensive | Journal slot or node store | Avoids `O(2^h)` work per signature (`pqcore/.../pqcore-lms/src/traversal.rs:1-8`) |
| BDS / fractal traversal state | No, but expensive and index-dependent | SSE-owned BDS state in the authenticated node store *(locked 15)* | Must be updated atomically with the index (`LMS_XMSS.md` §5.2) |
| Static seeds (`SEED`, `S_XMSS`, `SK_PRF`), tree identifier `I` | **Yes** | CSP region / key vault, never NVM plaintext | Secret key material (`LMS_XMSS.md` §9.2) |
| Public root, public seed | No | Anywhere | Public key material |
| Journal MAC key | **Yes** | Key vault slot, device-bound | Integrity and device binding of the journal (`nvm_journal.hpp:18-24`) |

The design consequence: the index is the security-critical part and the tree is
"merely expensive" (`FIRMWARE_REQUIREMENTS.md` §3.1). Every layout below keeps
the index small, redundant and outside the tree store.

## 2. Storage tiers

The tier model is fixed by `FIRMWARE_REQUIREMENTS.md` §3.2 (lines 125-133) and
updated by the locked decisions:

| Tier | Contents | Lifetime | Implementation today |
| --- | --- | --- | --- |
| OTP/eFuse | PUF helper data and OTP fallback root *(locked 9)*, initial index floor, lifecycle, SVN | permanent | `hal::IOtp` (`i_otp.hpp:15-30`); `SimOtp` 512 words (`sim_otp.hpp:19`); 2048-byte OTP array in the reserved window (`register_schema.toml:364-371`) |
| Secure NVM | authenticated journal (index, reserved, auth path, generation, floor block) | per signature | `hal::INvm` (`i_nvm.hpp:17-35`); `NvmJournal` (`nvm_journal.hpp:97-185`); `SimNvm` 8192 B (`sim_nvm.hpp:21`) |
| CSP SRAM | hot secret seeds, PRF keys, MAC key, DRBG state | per boot | 16 KiB `.csp_ram` linker region (`MEMORY_MAP.md:9-16`, `config.hpp:27-28`) |
| Bulk NVM (on-chip or external) | tree nodes, BDS state, cached child keys | long-lived | **Interface only today.** `LmsStateStore`/`NvmJournal` use the flat `INvm` interface; no external-NVM backend exists |
| ATE/host | provisioning records, public keys, custody records *(locked 14)* | manufacturing | PQFoundry ceremony (`pqfoundry/docs/architecture.md:44-56`) |

Measured host-model capacities that bound any layout today:

- `SimNvm::kCapacity = 8192` bytes (`sim_nvm.hpp:21`), i.e. two 4 KiB pages.
  The locked wear-leveling requirement (≥ 64 journal pages) is 32× larger than
  the host model; see §5.7 and the new open question.
- `SimOtp::kWords = 512` (`sim_otp.hpp:19`), i.e. 2048 bytes, identical to the
  schema's OTP region size (`register_schema.toml:364-371`).
- Key vault geometry is now locked: one schema-generated geometry, 8 firmware
  slots of 64-byte wrapped keys mirrored by 8 hardware vault slots
  *(locked 11)*. The host model's old 4-slot × 32-byte array
  (`bsp/sim_host/sim_mmio.hpp:43-44`) is a pre-lock model and must be regenerated
  to match.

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
With locked decision 3 every approved `n=24/32` set is a signing target.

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

- **XMSS-SHA2_10_256 (h=10, n=32).** Full tree 32 KiB; one journal slot holds
  the auth path (320 B) plus metadata, MAC and CRC. The 32 KiB tree does not fit
  the 8 KiB host NVM, so the tree is recomputed from the seed (2^10 leaves)
  rather than stored.
- **XMSS-SHA2_16_256 (h=16).** Tree 2 MiB > host NVM. Auth path 512 B fits the
  expanded 800-byte journal field (§5.5). Node store is external by height
  *(locked 4)*.
- **XMSS-SHA2_20_256 (h=20).** Tree 32 MiB; auth path 640 B. BDS `k=4` +
  external node store *(locked 3-5)*.
- **HSS 5×h=20.** Index vector 5 × 20 bits = 100 bits, held in the 8-word index
  vector of the expanded journal (§5.5). PQCore uses `[u32; 8]`
  (`pqcore-lms/src/state.rs:219-220`).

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
  `pqcore-xmss/src/tree.rs:229`, `MAX_CACHED_HEIGHT = 10`). The LMS cache is
  `2047 * MAX_N` bytes (`lms.rs:30-33`, `MAX_N = 32` in `hash.rs:18`), i.e.
  65,504 B at `n = 32`.
- Above that height the auth path is recomputed deterministically from the seed
  (`pqcore-lms/src/traversal.rs:119-140`, `pqcore-xmss/src/traversal.rs:98-112`).
  The doc comment calls this "impractical" for LMS above 10
  (`traversal.rs:6-8`).
- **BDS itself is not implemented.** `pqcore-xmss/src/` has no `bds.rs`; the
  plan lists it as future work (`LMS_XMSS.md:721-737`). The BDS layout and
  memory numbers in `LMS_XMSS.md` §5.2 are targets, not measurements.
- The firmware side has no tree engine: `NvmJournal` stores at most an
  auth path (`nvm_journal.hpp:101`) and `LmsStateStore` stores only a 16-byte
  index record (`state_store_lms.hpp:29`).

### 4.1 Decision table (locked parameter coverage, implementation proposal)

Locked decisions 3-5 make every SP 800-208 set a signing target, fix `k=4`, and
require both node-store media by height. The exact height split is *(proposal)*:
on-chip NVM up to `h = 10` (a full tree is at most 32 KiB), external NVM from
`h = 15` up.

| Parameter class | Index storage | Auth path | Tree material | Rationale |
| --- | --- | --- | --- | --- |
| LMS/XMSS `h <= 10`, `n` 24/32 | Journal slot (u64 index) | In journal slot | On-chip NVM: full tree cache (≤ 32 KiB) or recompute from seed | Tree fits on-chip NVM; auth path ≤ 320 B |
| `h = 15` | Journal slot | Journal (480 B) | BDS `k=4` + external node store | Full tree 1 MiB no longer fits the small on-chip budget |
| `h = 16` | Journal slot | Journal (512 B) | BDS `k=4` + external node store | `FIRMWARE_REQUIREMENTS.md:167-168` |
| `h = 20` | Journal + OTP floor + monotonic counter | Journal (640 B) | BDS `k=4` + external authenticated node store; never the full tree | 32 MiB per key; now supported *(locked 3)* |
| `h = 25` | As `h = 20` | Journal (800 B) | BDS `k=4` + external node store | Supported *(locked 3)*, with the latency and space cost documented in §7 |
| XMSS^MT `d > 1` | Journal (u64) | Journal (`h*n` ≤ 1,920 B) | One BDS per layer; fractal scheduler later | `LMS_XMSS.md` §5.3 |
| HSS `L > 1` | Journal `u32[8]` + exhaustion flag | Journal per level | Bottom tree BDS; upper trees full-cached; cached signed child keys mandatory | `pqcore-lms/src/state.rs:88-206`, `LMS_XMSS.md` §5.3 |

At `k=4` the retained-node count is `2^4 - 4 - 1 = 11` and the active treehash
instances are `h - 4` (`LMS_XMSS.md:591-595`). The state grows by `11n` (352 B
at `n=32`) over `k=0`, while four fewer concurrent treehash instances are
needed. The exact worst-case update bound must be taken from the BDS paper at
implementation time, as the source itself says (`LMS_XMSS.md:591-595`).

## 5. On-disk layouts

All layouts below are byte offsets from the start of the record. Integer
encoding differs per layout and is stated.

### 5.1 Pre-lock implemented record (384 bytes, superseded)

From `src/crypto/nvm_journal.cpp:14-23` and `:147-196`. It is kept here only as
the starting point; locked decision 6 replaces it with §5.5 under the same magic
and version.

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
effectively `u16`. The expanded layout fixes this: flags is an explicit `u16`
at offset 6 and generation a `u64` at offset 12.

**Exhaustion finding:** `NvmJournal::reserve()` writes `leaf + 1U` with no
overflow check (`nvm_journal.cpp:377-394`), and the reader accepts
`reserved + 1U == index` with `u32` wraparound (`:135-138`). At
`leaf = 0xFFFFFFFF` the journal would wrap to index 0 and still validate.
`LmsStateStore` does guard this (`state_store_lms.cpp:95-98`, `kOverflow`),
and FR-STS-11 requires exhaustion before the last leaf
(`FIRMWARE_REQUIREMENTS.md:87`). The expanded layout adds the exhaustion flag
and locked decision 8 defines the response.

Two pre-lock slots = 768 bytes. `kNoReservation = 0xFFFFFFFF`
(`nvm_journal.hpp:105`), `kFloorBlockSize = 1024` (`:107`, now only a default
per locked decision 2), `kMacBytes = 32` (`:102`), `kAuthPathBytes = 320`
(`:101`).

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

### 5.4 OTP floor (locked: OTP + counter, per-set block size)

`NvmJournal` uses 32 OTP words starting at a caller-provided `otp_word_base`
(`nvm_journal.hpp:109-111`), one bit per block. The pre-lock code used one
global `kFloorBlockSize = 1024` (`nvm_journal.cpp:198-218`): 32 words = 1024
bits = 1024 blocks = 1,048,576 leaves. Locked decisions 1-2 keep OTP as a floor
but make the block size per-parameter-set metadata (offset 11 of the journal
header, §5.5), and add the hardware counter as the exact floor.

Capacity limits, derived from the schema and code:

| Resource | Size | Leaves representable at 1024/bit |
| --- | ---: | ---: |
| OTP used by one floor today | 32 words = 128 B | 1 Mi (h=20 exactly) |
| Whole OTP window | 2048 B (512 words) | 16 Mi (h=24) if every word were floor |
| One `h=25` tree | 2^25 leaves | Needs 32,768 bits = 4 KiB OTP, twice the window |

So a single global block size cannot serve every set: at `h=25` the block must
be ≥ 2048 just to fit the OTP window, and the OTP also holds the PUF helper,
lifecycle words (`device_lifecycle.hpp:50-52`), the SVN counter
(`anti_rollback.hpp:27`) and the root. For HSS the leaves number up to 2^200 and
a bit-per-block floor cannot represent them at all; the hardware counter is
then the only exact floor and OTP is a coarse backstop. This is why the block
size is metadata per key *(locked 2)*.

Locked R2-3 caps each key's floor allocation at **256 bytes (2048 bits)** and
records the computed budget at provisioning. Arithmetic: at `h=20` a block of
512 leaves fits the cap exactly; at `h=25` the cap forces a block of at least
16,384 leaves (`2^25 / 2048`). The cap is a maximum, not an allocation: eight
keys at 256 B would consume the entire 2048-byte OTP window, leaving nothing
for the root, PUF helper, lifecycle and SVN. The per-key budgets must be
summed at provisioning and the sum must fit.

### 5.5 Locked: expanded `NvmJournal` record v1 (1,024 bytes per slot)

Locked decision 6: since nothing has been released, the format is **redefined
as v1** - same magic `JRNL`, same version 1 - with the expanded layout. There
is no v2 and no migration tooling. The layout keeps the two-slot,
MAC-then-CRC discipline and the reserve-before-sign protocol.

| Offset | Size | Field | Encoding | Notes |
| ---: | ---: | --- | --- | --- |
| 0 | 4 | magic | LE u32 `0x4A524E4C` ("JRNL") | unchanged |
| 4 | 2 | version | LE u16 = 1 | unchanged |
| 6 | 2 | flags | LE u16 | bit0 committed, bit1 reserved, bit2 exhausted |
| 8 | 2 | params_id | LE u16 | 1 = LMS/HSS, 2 = XMSS |
| 10 | 1 | levels | u8 | HSS levels, 1 for XMSS |
| 11 | 1 | floor_block_log2 | u8 | OTP floor block = 2^value leaves; per-parameter-set metadata *(locked 2)* |
| 12 | 8 | generation | LE u64 | strictly increasing |
| 20 | 32 | index vector | 8 × LE u32 | XMSS: `index[0]` = low half, `index[1]` = high half of u64; HSS level `i` in `index[i]`, level 0 most significant |
| 52 | 8 | epoch | LE u64 | ceremony epoch (`reservation.rs:48-78`) |
| 60 | 2 | auth_length | LE u16 | ≤ 800 |
| 62 | 2 | reserved | - | must be zero |
| 64 | 800 | auth path | raw | `h*n`, zero-padded |
| 864 | 32 | MAC | HMAC-SHA-256 | over bytes 0..863, device-bound key in a key slot |
| 896 | 4 | CRC-32C | LE u32 | over bytes 0..895 |
| 900 | 124 | padding | 0x00 | 1,024-byte slot boundary |

Two slots = 2 KiB per key. This matches the `FIRMWARE_REQUIREMENTS.md:186-189`
estimate ("under 2 KiB") and the index capacity needed by
`pqcore-lms/src/state.rs:88-206`. The MAC key remains a `KeySlotTable` handle
and the journal refuses to operate without an active slot
(`nvm_journal.hpp:22-24`). Because the magic and version are unchanged and
nothing was released, old host fixtures are regenerated; no migration code
exists and none is needed *(locked 6)*.

### 5.6 Node store page (locked: 4 KiB page, both media by height)

Authenticated page for BDS stacks, full small trees and cached child keys.
4 KiB is no longer a proposal: the NVM page size is locked to 4 KiB
*(locked 7)*, and the node store uses on-chip NVM for small trees and
authenticated external NVM for large trees *(locked 4)*.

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
i.e. **128x-170x**. The page size is now fixed, so this cost is accepted. The
node store is an append-only log with batch commit (write a page with
`generation+1`, then update the journal pointer) and periodic compaction;
writing one updated auth-path node per signature must never erase a whole
sector.

Media split *(proposal implementing locked 4)*: `h <= 10` uses the on-chip NVM
backend; `h >= 15` uses the external authenticated backend. Both implement the
same page format and the same `INvm`-style read/write/erase/sync contract
(`i_nvm.hpp:17-35`), so the traversal code does not branch on media.

### 5.7 Region map (locked NVM properties, proposal layout)

Locked decision 7: 4 KiB pages, ≥ 100k erase cycles, atomic page writes, and a
journal region of at least 64 pages for wear leveling. The map below applies
that to a device NVM; it is a production proposal, not the host model.

| Region | Pages | Size | Contents |
| --- | ---: | ---: | --- |
| Boot/A-B | 1 | 4 KiB | A/B metadata (2 × 140 B) + boot state |
| Journal arena | 64 | 256 KiB | Wear-leveled log of the 8 keys' two slots (1 KiB each), with a per-key superblock pointer |
| On-chip node store | 16 | 64 KiB | Small trees (`h <= 10`) and cached child keys |
| External node store | - | device-dependent | Large trees (`h >= 15`); 8,192 pages (32 MiB) per `h=20` tree |

The journal arena is **one shared physical arena** with per-key quotas and wear
accounting *(locked R2-1)*: a directory maps each key's two logical slots to
physical pages, tracks each key's quota and records per-key wear. Wear is
therefore charged to the key that caused it, not to the device as a whole.

The 8 KiB `SimNvm` is kept and wrapped by a **page/wear decorator** (4 KiB
pages, erase-cycle accounting, atomic page writes) for tests *(locked R2-2)*;
the host model itself does not change.

## 6. Wear, atomicity and power-loss recovery

### 6.1 Write amplification and wear (locked NVM properties)

| Operation | NVM traffic today | OTP traffic today |
| --- | ---: | --- |
| `provision()` | 1 slot write (384 B) + read-back | up to 1 bit per block |
| `reserve()` | 1 slot write (384 B) + sync + read-back | 0 |
| `commit()` | 1 slot write (384 B) + sync + read-back | `advance_floor` reads 32 words; burns bits when a block boundary is crossed |
| `abort()` | 1 slot write (384 B) + read-back | 0 |

One signature costs **2 slot writes, 2 syncs, 2 read-backs and 32 OTP word
reads** (`nvm_journal.cpp:254-333, 377-428`), plus one OTP bit per block. With
the locked NVM properties:

- a write is one 4 KiB page program (the 1 KiB slot lives inside a page);
- the journal arena has `W = 64` pages, each endurable for `E >= 100,000`
  erases;
- the log rotates, so total page programs until wear-out is `W * E = 6.4e6`;
- at two programs per signature the arena lasts **≈ 3.2 million signatures**
  (arithmetic from the locked numbers, not a measurement).

Wear is accounted per key over the shared arena *(locked R2-1)*: the 3.2M
figure is device-wide, and each key's quota bounds how much of it that key may
consume. Quota values are not yet specified (see §9).

Endurance is now specified; retention, program time and erase time are still
**not specified in the source**. The OTP floor bit rate is one bit per block,
so a 1,024-bit floor survives `1,024 * block` leaves.

### 6.2 Journal state machine (implemented)

`nvm_journal.hpp:6-20` documents `Idle -> Reserved -> Committed`, with abort
burning the reservation. The implementation makes "reserved" and "committed"
the two flag states of a slot, and generation the tie-breaker
(`nvm_journal.cpp:130-144, 278-291`). The expanded v1 record adds the
`exhausted` flag, which is latched and never cleared except by a re-key
ceremony *(locked 8)*.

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

  last leaf reserved: EXHAUSTED latched -> no further reserve;
  REKEY is proposed -> ceremony approval -> new epoch and key.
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
| counter ahead of journal | burn forward | *(proposal)* same rule as the PQCore plan (`LMS_XMSS.md` §8.3) |
| counter below journal | journal wins, report weakened rollback protection | *(proposal)* `LMS_XMSS.md` §8.3 |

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
4. **Floor ahead** - OTP/counter floor > journal index: refuse (`kRollback`);
   the key is unusable without operator action.
5. **Blank** - both slots erased: requires `provision()`.
6. **Lost** - both invalid but not erased: `kNotInitialized`; the KeySlot stays
   usable but the key must be retired by policy.
7. **Exhausted** - the index space is used up: the record is latched, no
   signature is possible, and a re-key is proposed. A **PQFoundry custody
   ceremony** authorizes it and provisions the new key and epoch *(locked 8,
   R2-4)*. The exhausted key is retained **verify-only** afterwards
   *(locked R2-5)*. Whether its secret state is also zeroized is not stated by
   the decision; see §9.

## 7. Read/write amplification and latency budgets

### 7.1 I/O counts (measured from code, not simulated timing)

| Path | NVM read | NVM write | sync | OTP read | OTP burn |
| --- | ---: | ---: | ---: | ---: | ---: |
| `initialize()` | 2 slots (768 B) + raw torn slot (384 B) | 0-1 slot | 0-1 | 32 words | 0 |
| `reserve()` | 0 (state in RAM) + read-back 384 B | 384 B | 1 | 0 | 0 |
| `commit()` | read-back 384 B | 384 B | 1 | 32 words | 0-1 bit |
| `abort()` | read-back 384 B | 384 B | 1 | 0 | 0 |

With the expanded 1 KiB record every count doubles in bytes: 2 KiB written and
2 KiB read per signature, still two page programs in the wear-leveled arena.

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
| `reserve` + `commit` on NVM | ≤ 2 ms | 2 KiB write + 2 KiB read + 2 syncs at an assumed 1 MB/s effective NVM |
| OTP floor read (32 words) | ≤ 100 µs | 32 synchronous OTP reads at an assumed 3 µs each |
| One signature at h=10 with cached tree | ≤ 10 ms | one leaf (~1,000-8,700 hashes) + journal |
| One signature at h=20 with BDS warm | ≤ 50 ms | one leaf + BDS scheduling (`k=4`) |
| First signature at h=20 (cold) | ≤ 60 s | initial tree 1.1e9 hashes at 48 MHz |
| First signature at h=25 (cold) | ≤ 30 min | 32× the h=20 tree, arithmetic only |
| Key provisioning (PQFoundry) | minutes | key generation + ceremony |

Every number in the `Target` column is a proposal derived from the stated
assumption; none is measured. The `h=25` support locked by decision 3 is a
correctness commitment, not a low-latency one.

## 8. What must be in hardware versus firmware

| Function | Where | Why | Source |
| --- | --- | --- | --- |
| Monotonic floor (exact) | **Hardware** counter in a tamper-resistant secure element *(locked 1, R2-11)*, never cleared by zeroize reset | Software cannot resist rollback of its own storage | `FIRMWARE_REQUIREMENTS.md:214-229`, `LMS_XMSS.md` §8.3-8.4 |
| OTP block floor | Hardware OTP + firmware policy; block size in key metadata *(locked 2)* | OTP is one-way hardware; policy is firmware | `nvm_journal.cpp:198-252` |
| Index comparator | Hardware, redundant + FI-guarded | A single fault on a compare can sign a stale leaf | `FIRMWARE_REQUIREMENTS.md:251-255`, `journal_handoff.cpp:28-78` |
| Key slots and zeroize | Hardware vault (8 × 64 B) + firmware table *(locked 11)* | Secrets must not cross into general RAM | `key_slot_table.hpp:4-8`, `register_schema.toml:265-295` |
| Journal MAC | Hardware HMAC engine | Key never leaves the vault | `nvm_journal.hpp:38-55` |
| Auth-path cache and BDS state | Hardware SRAM, SSE-owned *(locked 15)* | Fast, zeroized on tamper | `FIRMWARE_REQUIREMENTS.md:241-247` |
| External node store driver | Firmware HAL driver first, SSE DMA later *(locked R2-6)* | Bring-up simplicity; DMA moves CPU load off the core later | `i_nvm.hpp:17-35` |
| Journal record encode/decode and recovery policy | Firmware | Policy, testable in host sim | `nvm_journal.cpp` |
| HSS index vector and per-level exhaustion | Firmware (hardware mirrors the floor) | 256-bit carry logic | `pqcore-lms/src/state.rs:88-206` |
| Traversal scheduling (BDS/fractal) | Firmware, hash batches to accelerator | Index-dependent scheduling | `LMS_XMSS.md` §5.2-5.3 |
| Tree node hashing | Accelerator (Keccak/SHA-256) | Bulk work | `pqcore/docs/hw/KERNEL_SPEC.md` |
| Tamper detection | Hardware sensors; firmware response | Analog vs policy | `i_tamper.hpp:13-20`, `register_schema.toml:154-161` |

## 9. Open questions for the owner

Resolved by the 2026-12-23 lock (round 1): floor mechanism and block size (Q1),
supported parameter sets (Q2), node-store media (Q3), BDS `k` (Q4), journal
version and migration (Q5), NVM endurance and page size (Q6), exhaustion policy
(Q7). The root, KDF, vault, attestation, session and backup questions are
resolved in `KEY_MANAGEMENT.md`.

Resolved by round 2: arena sharing (shared, per-key quotas - R2-1), host NVM
model (decorator over the 8 KiB model - R2-2), OTP budget (per-set, capped at
256 B, recorded at provisioning - R2-3), re-key ownership (PQFoundry custody
ceremony - R2-4), exhausted-key retention (verify-only - R2-5), attestation-key
algorithm (stateful LMS/XMSS - R2-7), SSE FI evaluation (full evaluation before
production keys - R2-8), counter retention (secure element - R2-11).

Remaining and new questions:

1. **OTP budget sum.** Each key can claim up to 256 B, but the whole OTP window
   is 2048 B and also holds the root, PUF helper, lifecycle and SVN. What is the
   per-device budget split, and who enforces the sum at provisioning?
2. **Attestation-key journaling.** Which journal/quota does the stateful
   attestation key use (its own key id in the shared arena?), how is its
   rollback protected, and what happens when it exhausts? Where is its
   certificate chain stored and how is it revoked?
3. **Secure-element interface.** Which secure element, over which bus
   (I2C/SPI), with what protocol? What happens when the SE is absent or fails -
   fail closed? What is the per-reservation latency, the counter's own wear
   limit, and is the SE itself attested?
4. **Exhausted-key secret handling.** "Retained verify-only" is recorded; is
   the secret state zeroized after the re-key, and is the final index kept for
   audit?
5. **External node-store bus.** The HAL driver comes first *(R2-6)*; which bus
   (SPI/QSPI/other) and controller?
6. **Wear quota policy.** With per-key quotas *(R2-1)*, what quota does each key
   get and who charges wear - firmware or the arena directory in the SSE?
7. **PUF instability threshold.** "Repeated unstable boots" *(R2-13)* needs a
   count and an owner; is the switch recorded in OTP forever?
8. **Attestation certificate chain size.** A manufacturer chain for a stateful
   LMS/XMSS attestation key may not fit the on-chip NVM; where does it live?

## 10. Non-claims

No hardware has been tested. No power-loss campaign has run on a real device.
No constant-time property is claimed for firmware traversal (PQCore owns the CT
evidence). No FIPS 140-3, CC, EUCC or MISRA compliance is claimed. The BDS
memory figures are targets from the PQCore plan, not measurements, and BDS is
not implemented in either repository today. The wear-lifetime figure is
arithmetic over the locked endurance and page count, not a measurement.
