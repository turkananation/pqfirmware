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
| 3 | All SP 800-208 sets are supported for signing, which requires the external node store and BDS for `h = 20/25` | BDS + node store are mandatory, not optional. The constrained arena profile signs to `h = 20` with `h = 25` verify-only; the extended 1,280-page profile signs every set (follow-up resolution, 2026-12-23) | Old §9 Q2 |
| 4 | Node store uses both media by height: on-chip NVM for small trees, authenticated external NVM for large trees | One `INvm`-like interface with two backends and a height threshold | Old §9 Q3 |
| 5 | BDS traversal default `k = 4` | Retained nodes `2^4-4-1 = 11`; active treehash instances `h-4`; state grows by `11n` over `k=0` | Old §9 Q4 |
| 6 | Journal format is **v1** with the expanded layout (nothing has been released); no v2 and no migration tooling | Magic and version stay `JRNL`/1; the 384-byte layout is superseded in place; host fixtures are regenerated | Old §9 Q5 |
| 7 | NVM: 4 KiB pages, ≥ 100k erase cycles, atomic page writes, journal region ≥ 64 pages for wear leveling | Region map is page-based; the host model is too small. Engineering resolution 2 sets a 256-page constrained profile; the extended profile is 1,280 pages | Old §9 Q6 |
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
| R2-1 | Journal arena: one shared physical arena with per-key quotas and wear accounting | The arena is shared (not per key); a directory maps each key's logical slots to physical pages and tracks quota and wear per key. The size is 256 pages in the constrained profile and 1,280 in the extended profile | §9 Q1 |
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
| OTP/eFuse | PUF helper data and OTP fallback root *(locked 9)*, initial index floor, lifecycle, SVN | permanent | `hal::IOtp` (`i_otp.hpp:15-30`); `SimOtp` 512 words (`sim_otp.hpp:19`); 2048-byte OTP array in the reserved window (`register_schema.toml:427-434`) |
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

The `n = 16` row in `FIRMWARE_REQUIREMENTS.md:145` (`XMSS-SHAKE_20 (n=16)`,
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
| 40/8 | 5 | 1,280 B | 1 KiB | 16 KiB |
| 60/12 | 5 | 1,920 B | 1 KiB | 24 KiB |

The last column is the sum over layers of `(2^(h'+1)-1)*n`: 131,008 B for
20/2, 8,064 B for 20/4, 16,128 B for 40/8 and 24,192 B for 60/12.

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
| `h = 25` | As `h = 20` | Journal (800 B) | BDS `k=4` + external node store | Signing in the extended profile (1,024-page quota); verify-only in the constrained profile |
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
| 6 | 2 | flags | LE u16 | bit 0 committed, bit 1 reserved (repacked from the earlier overlapping LE u32 write, `nvm_journal.hpp`) |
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
effectively `u16`. **Resolved in the current record:** flags is now written as
an explicit `u16` at offset 6 with a compile-time disjointness assertion. The
expanded layout (u64 generation at offset 12) remains the longer-term plan.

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
durability role but not its API (`POST_BOOT_IMPLEMENTATION.md:174-175`).

### 5.3 Implemented: PQCore journals

**LMS/HSS** (`pqcore-lms/src/state.rs:31-45, 237-265`): currently **1,995
bytes** = header 899 B (`magic[8] "PQC-HBS2" | version u16 = 2 | params u32 |
key_id[32] | generation u64 | levels u8 (bit7 = exhausted) | index[8]×u32 |
auth_leaf u32 | auth_tree u64 | auth[800]`) `| cache[1,064] | tag[32]`. The
800-byte auth path is the `h=25, n=32` maximum (`traversal.rs:17-18`). The
cache is the HSS P0 remediation's per-parent signature cache:
`MAX_CACHE_BYTES = 7 × 152` (one 152-byte entry per parent level,
`hss.rs:455-471`). The earlier 931-byte one-level record (`"PQC-HBS1"`,
version 1) is superseded; the remediation is still in progress
(`READINESS_PLAN.md` item 1).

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
(`nvm_journal.hpp:133-135`), one bit per block. The pre-lock code used one
global `kFloorBlockSize = 1024` (`nvm_journal.cpp:198-218`): 32 words = 1024
bits = 1024 blocks = 1,048,576 leaves. Locked decisions 1-2 keep OTP as a floor
but make the block size per-domain metadata (journal header byte 14, §5.5), and add the hardware counter as the exact floor.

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
summed at provisioning and the sum must fit. (Crypto-agility resolution:
OTP is now per domain, so the sum is over domains, not keys; see §10.2 and §11.)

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
| 8 | 2 | algorithm_id | LE u16 | agility metadata (§11.4): LMS, XMSS, ML-DSA, ... |
| 10 | 2 | parameter_set_id | LE u16 | the set within the algorithm |
| 12 | 1 | domain_id | u8 | boot, attestation, signing, recovery, reserved (§11.2) |
| 13 | 1 | levels | u8 | HSS levels, 1 for XMSS |
| 14 | 1 | floor_block_log2 | u8 | OTP floor block = 2^value leaves; per-domain metadata |
| 15 | 1 | reserved | - | must be zero |
| 16 | 8 | generation | LE u64 | strictly increasing |
| 24 | 32 | index vector | 8 × LE u32 | XMSS: `index[0]` = low half, `index[1]` = high half of u64; HSS level `i` in `index[i]`, level 0 most significant |
| 56 | 4 | key_id | LE u32 | identifies the key within the domain |
| 60 | 8 | epoch | LE u64 | ceremony epoch (`reservation.rs:48-78`) |
| 68 | 2 | auth_length | LE u16 | ≤ 800 |
| 70 | 2 | reserved | - | must be zero |
| 72 | 800 | auth path | raw | `h*n`, zero-padded |
| 872 | 32 | MAC | HMAC-SHA-256 | over bytes 0..871, device-bound key in a key slot |
| 904 | 4 | CRC-32C | LE u32 | over bytes 0..903 |
| 908 | 116 | padding | 0x00 | 1,024-byte slot boundary |

Two slots = 2 KiB reserved per key (1,816 B of used content: 908 B per slot
before padding). That is at the top of the `FIRMWARE_REQUIREMENTS.md:186-189`
estimate ("under 2 KiB" for the content) and covers the index capacity needed by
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
journal region of at least 64 pages for wear leveling. Two arena profiles are
defined (§10.1): the constrained 256-page (1 MiB) and the extended 1,280-page
(5 MiB). The map below applies that to a device NVM; it is a production
proposal, not the host model.

| Region | Constrained | Extended | Contents |
| --- | ---: | ---: | --- |
| Boot/A-B | 1 page (4 KiB) | 1 page | A/B metadata (2 × 140 B) + boot state |
| Journal arena | 256 pages (1 MiB) | 1,280 pages (5 MiB) | Wear-leveled log of the keys' two slots (1 KiB each), per-key superblock pointer, SSE-owned quota/wear counters |
| On-chip node store | 16 pages (64 KiB) | 16 pages | Small trees (`h <= 10`) and cached child keys; external NVM for large trees |
| External node store | device-dependent | device-dependent | Large trees (`h >= 15`); 8,192 pages (32 MiB) per `h=20` tree |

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
the locked NVM properties and engineering resolution 2:

- a write is one 4 KiB page program (the 1 KiB slot lives inside a page);
- the journal arena has `W = 256` pages (constrained) or `W = 1,280` pages
  (extended), each endurable for `E >= 100,000` erases;
- the log rotates, so total page programs until wear-out is `W * E`:
  25.6e6 constrained, 128e6 extended;
- at `U = 3` page programs per signature (resolution 10) the arena lasts
  **≈ 8.53 million signatures** (constrained) or **≈ 42.67 million**
  (extended) - arithmetic from the stated numbers, not a measurement.

Wear is accounted per key over the shared arena: the SSE owns the counters
(resolution 7) and each key's quota bounds how much of the lifetime it may
consume (split and arithmetic in §10.1).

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
| First signature at h=25 (cold, extended profile) | ≤ 30 min | 32× the h=20 tree, arithmetic only |
| Key provisioning (PQFoundry) | minutes | key generation + ceremony |

Every number in the `Target` column is a proposal derived from the stated
assumption; none is measured. `h=25` signing is committed only in the extended
profile, where the cold-start cost above applies.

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

Remaining items were taken up in round 3 and are consolidated in §11: OTP is
owned per security domain (the earlier four-key cap is gone), the attestation
key is `h = 10`, wear
counters are SSE-owned, `h = 25` is verify-only only in the constrained profile, and the OTP map has
one owner. The secure-element part and the X25519 implementation still need
owner sign-off.

## 10. Engineering resolutions (2026-12-23, owner may override)

These are engineering resolutions from the owner, not locked decisions and not
mere proposals. Where a number differs from the earlier proposal record, the
resolution is the current value.

### 10.1 Arena profiles and wear quotas

Two arena profiles are defined (follow-up, 2026-12-23). Both use `U = 3` page
programs per signature (journal write, BDS update, tree node - resolution 10),
4 KiB pages and ≥ 100k erase cycles.

| Profile | Pages | Flash | Page programs | Signatures at U=3 | Signing support |
| --- | ---: | ---: | ---: | ---: | --- |
| Constrained | 256 | 1 MiB | 25,600,000 | 8,533,333 | `h ≤ 20`; `h = 25` verify-only |
| Extended | 1,280 | 5 MiB | 128,000,000 | 42,666,666 | all SP 800-208 sets |

Flash capacity cost is `pages × 4 KiB`: the extended profile adds 4 MiB
(1,024 pages) over the constrained one. The extended profile is recommended as
the product default when `h = 25` signing is required.

**Constrained split (256 pages):**

| Consumer | Slots | Pages | Page programs | Signatures at U=3 |
| --- | ---: | ---: | ---: | ---: |
| Boot journal | 1 | 8 | 800,000 | 266,666 |
| Attestation key | 1 | 4 | 400,000 | 133,333 (tree exhausts at 1,024) |
| Signing keys 0-3 | 4 | 48 each | 4,800,000 each | 1,600,000 each |
| Spare / re-key | 2 | 52 | 5,200,000 | - |
| **Total** | 8 | **256** | **25,600,000** | **8,533,333** |

**Extended split (1,280 pages = the 256-page base + 1,024 for one h=25 key):**

| Consumer | Slots | Pages | Page programs | Signatures at U=3 |
| --- | ---: | ---: | ---: | ---: |
| Boot journal | 1 | 8 | 800,000 | 266,666 |
| Attestation key | 1 | 4 | 400,000 | 133,333 (tree exhausts at 1,024) |
| Signing keys 0-3 | 4 | 48 each | 4,800,000 each | 1,600,000 each |
| h=25 signing key | 1 | 1,024 | 102,400,000 | 34,133,333 (tree exhausts at 33,554,432) |
| Spare / re-key | 1 | 52 | 5,200,000 | - |
| **Total** | 8 | **1,280** | **128,000,000** | **42,666,666** |

The h=25 allocation of 1,024 pages is a rounded, power-of-two figure: the tree
needs `2^25 × 3 / 100,000 = 1,006.6 → 1,007` pages, so 1,024 leaves 1.7%
headroom. Assigning the h=25 key to one of the four 48-page signing slots
instead would free 48 pages but could not exhaust the tree.

**Pages needed to carry one key to exhaustion** (`ceil(2^h × 3 / 100,000)`):

| Class | Leaves | Pages at U=3 | Constrained 48-page quota | Extended h=25 quota |
| --- | ---: | ---: | --- | --- |
| h=10 | 1,024 | 1 | yes | yes |
| h=16 | 65,536 | 2 | yes | yes |
| h=20 | 1,048,576 | 32 | yes | yes |
| h=25 | 33,554,432 | 1,007 | **no (verify-only)** | yes (1,024) |

In the constrained profile four h=20 signing keys need 128 of the 192 pages
assigned, so `h ≤ 20` fits. In the extended profile the h=25 key has enough
quota to exhaust its tree, so every SP 800-208 set is fully supported.

Attestation sizing rule (resolution 1): one page of quota per 10,000
signatures. At `h=10` the tree holds 1,024 quotes, so one page covers it; four
pages are assigned, i.e. 40,000 signatures of quota, and the tree is the real
limit. (The wear column of §10.1 gives 133,333 signatures from four pages at
U=3; 40,000 is the quota rule and 133,333 the endurance limit, and the
1,024-leaf tree binds below both.)

### 10.2 OTP allocation: per security domain

**Crypto-agility resolution (2026-12-23):** OTP is allocated per **security
domain**, never per key or algorithm. A key consumes no OTP. Each domain has
one monotonic floor and one secure-element counter range, and a re-key stays
inside the domain above its floor. The earlier per-key cap of 256 B and the
"seven-key" table are therefore superseded: there is no eighth-key problem,
because keys do not own OTP.

**OTP map within the 2,048-byte window (relative offsets):**

| Region | Offset | Bytes | Contents |
| --- | ---: | ---: | --- |
| Root/helper | 0x000 | 512 | PUF helper 64, fallback root 32, lifecycle 12, SVN 4, firmware-key digest 32, root digest 32 = 176 used, 336 spare |
| Domain-floor table | 0x200 | 512 | 8 entries × 64 B |
| Reserved pool | 0x400 | 1,024 | words 0-1: claim/enable bitmaps and provisioning-complete flag; words 2-255 (1,016 B): future domain entries or floor growth |
| **Total** | | **2,048** | |

**Domain entry (64 B):**

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 1 | version |
| 1 | 1 | domain id |
| 2 | 1 | `block_log2` |
| 3 | 1 | flags (bit0 enabled, bit1 sealed, bit2 retired) |
| 4 | 8 | SE counter base (u64) |
| 12 | 4 | SE counter count (u32) |
| 16 | 48 | floor bitfield (384 bits) |

**Utilisation:**

| Domains in use | Floor bytes used | Free in table | Reserved pool |
| ---: | ---: | ---: | ---: |
| 4 (boot, attestation, signing, recovery) | 256 | 256 | 1,024 |
| 8 | 512 | 0 | 1,024 |
| 8 + 15 from the pool | 1,472 (512 table + 960 pool) | 0 | 64 (2 control words + 14 payload words); 23 domains total |

**Per-domain floor capacity (384 bits):**

| h | Minimum power-of-two block | Bits used at that block |
| ---: | ---: | ---: |
| 10 | 4 | 256 |
| 16 | 256 | 256 |
| 20 | 4,096 | 256 |
| 25 | 131,072 | 256 |

The 64-byte entry cannot hold a fine-grained floor for `h=25`: the block must
be 131,072 leaves. That is acceptable because the secure-element counter is the
exact primary floor and the OTP floor is a backstop.

**Claiming a new domain:** burn the enable bit of a free entry, write the domain
id, block size and SE counter range, and record it in `otp_map` - one-way,
never re-used after retirement. When the table is full, take an entry from the
1,024-byte pool: its first two words are the claim/enable bitmaps, so 254
payload words remain, enough for 15 more 64-byte entries (23 domains total).

### 10.3 Supported parameter sets

| Function | Constrained profile | Extended profile |
| --- | --- | --- |
| Verification | every SP 800-208 set | every SP 800-208 set |
| On-device signing | `h ≤ 20` | every SP 800-208 set |
| `h = 25` signing | verify-only | supported |

This restores locked decision 3 ("all SP 800-208 sets supported for signing")
for the extended profile; the constrained profile is the reduced SKU. The
h=25 row of the §4.1 decision table therefore means "signing in the extended
profile, verify-only in the constrained profile".

### 10.4 Exhausted-key zeroization (resolution 8)

**Retained (public material only):** public root, parameter set, certificate
chain (attestation key), final index in the audit record, epoch, ceremony
digest, and the terminal MACed journal record (`exhausted`, final index, empty
auth path) kept for audit.

**Erased:** key slots and all secret material - seeds (`SEED`, `S_XMSS`,
`SK_PRF`), OTS/WOTS chain values, BDS stacks, cached nodes, auth path, the
journal MAC key slot, the private key slot and transient buffers.

**Order of operations:**

1. The last reservation latches `EXHAUSTED`; every later `reserve()` is
   refused.
2. Complete or burn the in-flight signature.
3. A PQFoundry custody ceremony approves the re-key; the new key is
   provisioned first (OTP budget, journal region, certificate).
4. Write the audit record to NVM.
5. Zeroize the old key: RAM walk (`0xAA→0x55→0x00`, read-back), then vault
   zeroize with per-slot readback (R2-15).
6. Retire the old slots and keep the terminal record.
7. Confirm the new key operates, then return to service.
8. Never clear the old floor or the secure-element counter.

The old key's OTP bits are not reclaimed; retiring a key costs its OTP budget
permanently.

### 10.5 Attestation key (resolution 1)

`h = 10`: 1,024 leaves, 32 KiB full tree, one page per 10,000 signatures of
quota. It fits on-chip, is cheap to traverse, and a stateful attestation key is
used infrequently (one quote per boot is the current policy). Quota assigned: 4
pages (§10.1). Its certificate chain storage and revocation are still to be
defined.

### 10.6 OTP map (resolution 8)

One `otp_map` module in firmware owns the allocation table; PQFoundry provisions
it. Every consumer takes an enum from that map rather than a raw word base.

## 11. Crypto-agility resolution (2026-12-23, owner may override)

### 11.1 Principle

OTP is allocated per **security domain**, never per key or algorithm.
Algorithm truth lives in **metadata** (journal record, vault blob, PQCore
registry), not in hardware. Re-keying stays inside a domain.

### 11.2 Domain registry

| Id | Domain | Purpose | OTP entry | SE counter range *(proposal)* | Default keys |
| ---: | --- | --- | ---: | --- | --- |
| 0 | boot | boot-chain signing state | 0x200 | [0, 2^32) | boot key |
| 1 | attestation | device attestation quotes | 0x240 | [2^32, 2^33) | attestation key |
| 2 | signing | application signing | 0x280 | [2^33, 2^34) | signing keys |
| 3 | recovery | recovery / RMA signing | 0x2C0 | [2^34, 2^35) | recovery key |
| 4-7 | reserved | future | 0x300-0x3C0 | ranges 4-7 | none |

The exact SE range split is a proposal; the requirement is one range per
domain (resolution 1).

### 11.3 Re-key inside a domain

- The new key starts **above the domain floor** (OTP floor and SE counter).
- The old key is retired **verify-only** with a terminal journal record.
- **No OTP allocation is consumed** by the re-key.
- The domain floor never decreases; the SE counter advances.
- The extended-profile re-key reuses the signing domain's floor, so the
  eighth-key problem disappears entirely.

### 11.4 Algorithm agility in metadata

The journal record carries `algorithm_id` (offset 8), `parameter_set_id` (10),
`domain_id` (12), `levels` (13), `floor_block_log2` (14), `key_id` (56),
`epoch` (60), `generation` (16) and the index vector (24).

- **Key vault:** slots hold wrapped key blobs with a purpose/algorithm/
  generation header. A slot is not permanently bound to an algorithm; after
  retirement it may be reused for another.
- **Algorithm truth:** the accelerator kernel traits
  (`pqcore-hw-backend`) and the PQCore registry.
- **Adding an algorithm:** a firmware update and a metadata id - no OTP or
  register-map change. A new kernel may still need datapath work, but the
  register contract and the OTP map do not change.

### 11.5 SSE domain interface

| Register | Offset | Behaviour |
| --- | ---: | --- |
| `STS_DOMAIN_SELECT` | 0x0E0 | RW domain id 0-7; refused while a reservation is outstanding |
| `STS_DOMAIN_STATUS` | 0x0E4 | RO: enabled/sealed, SE counter present, current key id, floor block |
| `STS_FLOOR0/1` | 0x078/0x07C | RO floor of the selected domain (no offset change) |
| `STS_FLOOR_BLOCK` | 0x0D0 | RW block of the selected domain |

Counter read/advance: the SSE reads the selected domain's OTP floor and SE
counter, returns their maximum in `STS_FLOOR`, and on a reservation advances
the SE counter and burns OTP bits at block boundaries.

Fail-closed rules:

| Condition | Response |
| --- | --- |
| Invalid or disabled domain selected | `DOMAIN_INVALID`, no state change |
| Journal record's domain differs from the selection | `DOMAIN_MISMATCH`, refuse |
| SE or OTP floor unavailable | `FLOOR_UNAVAILABLE`, refuse signing |
| SE counter below the last observed value | latch `ROLLBACK`, refuse |
| Domain switch with an outstanding reservation | refuse |
| OTP floor ahead of the journal index | `kRollback` |

### 11.6 Attestation is a domain, not an algorithm

The attestation **domain** is fixed; its **algorithm** is metadata. The earlier
R2-7 choice of a stateful LMS/XMSS attestation key is therefore an algorithm
selection, not an architectural constant: ML-DSA is possible where the platform
supports it. If a stateful algorithm is selected, §5.3 of `KEY_MANAGEMENT.md`
applies. The certificate chain binds the domain's current key and must be
re-issued on re-key.

### 11.7 Hybrid session metadata

Algorithm ids (X25519, ML-KEM-768, HKDF-SHA-256) come from metadata and are
bound in the transcript. **No downgrade:** a missing half, an unknown id or a
single-KEM offer is rejected, and the confirmation MACs cover the transcript.
X25519 stays in the firmware transport, outside the FIPS boundary.

## 12. Open questions after the resolutions

Resolved by the resolutions: arena size and split, attestation height, `h=25`
signing support, wear-counter ownership, OTP map ownership, OTP key count and
block sizing, BDS charging.

Resolved by the crypto-agility resolution: OTP ownership (per domain), the
eighth-key problem (no per-key OTP), re-key OTP cost (none), the domain floor
table and reserved pool, and metadata-based algorithm agility.

Still open:

1. **Secure-element part** - no part is purchased; the SPI choice and HMAC
   mutual authentication need owner sign-off (procurement). Does the part
   support per-domain counters?
2. **X25519 implementation** - exact vetted implementation needs owner
   sign-off; it lives in the firmware transport layer, outside the FIPS
   boundary.
3. **PUF `R`/`B` measurement** - measured per device at provisioning and stored
   in OTP; the measurement procedure and pass criteria are not defined.
4. **Arena profile default** - extended (all sets) or constrained (h ≤ 20)?
5. **Attestation certificate chain** - storage size, verification and
   revocation; the attestation algorithm is now metadata.
6. **External node-store bus** - HAL driver first; bus/controller open.
7. **Custody operations** - share locations and restore rehearsal.
8. **Metadata id registry** - who assigns `algorithm_id` / `parameter_set_id`
   values, and how are they kept unique across firmware releases?
9. **Vault slot reuse policy** - after retirement, is a slot immediately reusable across algorithms, and who certifies the wrapped blob's erase?
10. **SE counter range assignment** - the per-domain base/count split is a proposal.

## 13. Non-claims

No hardware has been tested. No power-loss campaign has run on a real device.
No constant-time property is claimed for firmware traversal (PQCore owns the CT
evidence). No FIPS 140-3, CC, EUCC or MISRA compliance is claimed. The BDS
memory figures are targets from the PQCore plan, not measurements, and BDS is
not implemented in either repository today. The wear-lifetime figures are
arithmetic over the stated endurance and page counts, not measurements.
