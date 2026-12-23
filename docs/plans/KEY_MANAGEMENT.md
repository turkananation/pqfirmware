# Key management: hierarchy, lifecycle and wrapping

Status: **design plan.** Host simulation only. No hardware has been tested and
no FIPS 140-3, CC, EUCC or MISRA compliance is claimed. The cryptographic
boundary is `pqcore-module` only; firmware key handling is outside it
(`docs/FIPS_BOUNDARY.md:3-6`, `docs/ROADMAP.md:21`).

Citation conventions: `path:line` source range, `path §N` document section.
*(measured)* = read from a source file; *(proposal)* = this document's design.

## 0. Source map

| Source | Establishes |
| --- | --- |
| `pqfirmware/docs/FIRMWARE_REQUIREMENTS.md` §2.4, §4, §5 | FR-KEY-01..06, the key hierarchy sketch, CSP memory budget |
| `pqfirmware/include/pqfw/crypto/key_slot_table.hpp`, `src/crypto/key_slot_table.cpp` | Handle and slot lifecycle |
| `pqfirmware/include/pqfw/fips/zeroize_controller.hpp`, `src/fips/zeroize_controller.cpp` | The zeroize walk |
| `pqfirmware/include/pqfw/core/zeroize.hpp` | `secure_zeroize`, `Zeroizing<T>` |
| `pqfirmware/include/pqfw/app/security_monitor.hpp`, `src/app/security_monitor.cpp` | Tamper → fault → zeroize → reset wiring |
| `pqfirmware/include/pqfw/hal/{i_otp,i_tamper,i_reset,i_entropy}.hpp` | OTP, tamper, reset, entropy contracts |
| `pqforge_hal/register_schema.toml` | Key-vault registers, OTP array, zeroize strobes |
| `pqfoundry/crates/pqfoundry-device/src/{puf,otp,index,state,agent}.rs` | PUF enrollment, OTP counter, reserve-burn-commit, provisioning state machine |
| `pqfoundry/docs/architecture.md` | Provisioning flow, trust boundaries |
| `pqcore/docs/planning/LMS_XMSS.md` §3-4, §8-9 | State key discipline, reservation, SP 800-208 restrictions |

## 0.1 Locked decisions (2026-12-23)

The owner locked the key-management decisions below. They are normative for
this document.

| # | Locked decision | Consequence | Closes |
| ---: | --- | --- | --- |
| 1 | Anti-rollback floor: OTP block floor **and** hardware monotonic counter, effective = max; the AON counter is never cleared by a zeroize reset | The floor is not a key, but it survives every key zeroize; key metadata records the OTP block size | `STATEFUL_TREE_STORAGE.md` §9 Q1 |
| 2 | OTP block size per parameter set, recorded in key metadata | Journal header byte 14 `floor_block_log2`; provisioning records it per key | - |
| 9 | Root of trust: PUF-derived root with OTP helper data; OTP-stored root as fallback | Two root paths, PUF first; helper data in OTP | round-1 Q1 |
| 10 | KEK KDF: HKDF-SHA-256 with explicit purpose labels | Every derivation names its purpose; no unlabeled KDF use | round-1 Q2 |
| 11 | Vault geometry: one schema-generated geometry, 8 firmware slots of 64-byte wrapped keys mirrored by 8 hardware vault slots | The old 8-vs-4 mismatch is gone; `KEY_VAULT_DATA` is written 16 words per slot | round-1 Q3 |
| 12 | Attestation key: per-device key derived from the root, certified by the manufacturer chain | No separately provisioned attestation key; a certificate chain must be stored and verified | round-1 Q4 |
| 13 | Session keys: ephemeral per transport session, bound to the device root, discarded on close | No long-term transport key; a session establishment protocol is needed | round-1 Q5 |
| 14 | Key backup: quorum-wrapped backup in PQFoundry custody records (custodian quorum) | Custody, split knowledge, audit and restore policy become requirements; see §6.1 for the SP 800-208 tension | round-1 Q6 |

The remaining row of the original hierarchy (the journal MAC key) is unchanged; the DRBG seed-protection row is retired by R2-16. Consequences needing owner
attention are in §11.

### 0.1.1 Round 2 (2026-12-23)

Entries are numbered `R2-n` to avoid colliding with the first table.

| Id | Locked decision | Consequence | Closes |
| ---: | --- | --- | --- |
| R2-1 | Journal arena: one shared physical arena, per-key quotas and wear accounting | The attestation key and signing keys share one arena with quotas | §11 |
| R2-3 | OTP budget computed per set from height and block size, capped at 256 B per key, recorded at provisioning | Provisioning must compute and store the budget; the per-device sum is bounded | §11 |
| R2-4 | Re-key authorized and provisioned by a PQFoundry custody ceremony | The device cannot self-re-key; custody records cover it | §11 |
| R2-5 | Exhausted key retained verify-only after re-key | Verification keys stay; signing stops | §11 |
| R2-7 | Attestation key is stateful LMS/XMSS | Needs its own index journaling, rollback protection, exhaustion/re-key, certificate storage and revocation | round-1 Q4 |
| R2-9 | Custody backup scope: root/KEK and provisioning records only, never HBS one-time-signature material (SP 800-208 §8.1) | The backup is compatible with the export restriction; HBS keys are not backed up | round-1 Q4 |
| R2-10 | Custody quorum 3-of-5 | At least three independent custodians must cooperate to restore | round-1 Q4 |
| R2-11 | Monotonic counter held by a tamper-resistant secure element; no battery-backed AON counter | The SE becomes a required component with its own interface and failure policy | §11 |
| R2-12 | Session establishment: hybrid X25519 + ML-KEM | Adds X25519, which PQCore does not implement; needs a dependency decision and a hybrid KDF spec | round-1 Q5 |
| R2-13 | PUF fallback: one-way switch to the OTP root after a provisioning flag or repeated unstable boots | The fallback is irreversible and must be recorded in OTP | round-1 Q5 |
| R2-14 | HKDF labels: a central registry, one const table, a uniqueness test | Labels are centralized and compile/test-checked | round-1 Q6 |
| R2-15 | Vault zeroize: one strobe for all slots, then per-slot readback; failure latches | Zeroize is verified at slot granularity | round-1 Q7 |
| R2-16 | DRBG state is never persisted; reseed on every boot | K4 (DRBG seed protection) is retired; every boot needs fresh entropy | round-1 Q8 |


## 1. Principles

1. **CSP** means critical security parameter: secret keys, seeds, PRF keys,
   state MAC keys, DRBG state (`FIRMWARE_REQUIREMENTS.md:13-14`).
2. **No raw pointer escapes.** Key slots are typed, generation-checked
   handles (`FIRMWARE_REQUIREMENTS.md:64-71`, FR-KEY-02).
3. **Only public keys and digests leave the CSP region**
   (`FIRMWARE_REQUIREMENTS.md:294-295`).
4. **Every CSP buffer is zeroized on release, error and reset**, by a
   volatile-write loop (`FIRMWARE_REQUIREMENTS.md:68`, FR-KEY-03; pattern
   `0xAA -> 0x55 -> 0x00` with read-back in
   `include/pqfw/core/zeroize.hpp:5-31`).
5. **Key material is never logged**; traces carry public digests only
   (FR-KEY-04; `pqverify/docs/pqtrace.md:95-120`).
6. **A stateful signing key's index is as sensitive as the key**
   (`FIRMWARE_REQUIREMENTS.md:113-123`); see `STATEFUL_TREE_STORAGE.md`.

## 2. The hierarchy

The requirement sketch (`FIRMWARE_REQUIREMENTS.md:282-295`):

```text
OTP/PUF root
  -> device key-encryption key (KEK, non-exportable)
      -> firmware verification public key (trust anchor)
      -> state-journal MAC key
      -> DRBG seed protection
      -> attestation key
      -> session/transport keys
```

Expanded with rank, secrecy and where each item lives *(proposal filling gaps
the source leaves open)*:

```text
  [rank 0]  device root secret  (PUF secret or OTP root key)         non-exportable
                |
                +-- KDF --> [rank 1] KEK (in vault)                    non-exportable
                                |
                +--------------+--------------+-------------+-------------+
                |                             |             |             |
        [rank 2] journal MAC key      DRBG seed wrap   attestation    session/transport
                 (HMAC-SHA-256)        key (if any)    signing key    key (if any)
                |                             |             |
        [rank 3] node-store MAC key    DRBG state     LMS/XMSS leaf key
```

Rank rule: a key may wrap only keys of strictly lower rank. The KEK never
leaves the vault and is never wrapped. Public verification keys are not secret
and are not "wrapped" in any meaningful sense; their **integrity** is what
matters, so their digest belongs in OTP (see §5.2).

Locked decision 10: the KEK and its children are derived with **HKDF-SHA-256**
(RFC 5869) and an explicit purpose label per derivation (for example
`PQFW/fw/v1/kek`, `PQFW/fw/v1/journal-mac`, `PQFW/fw/v1/attestation`). The label is
carried in the wrapped-blob header (§6, W-2) and in the HKDF `info` input, so a
key derived for one purpose cannot be used for another. No unlabeled KDF call
is permitted.

Locked R2-14: the labels live in **one central registry** - a single `const`
table - with a uniqueness test, so two purposes cannot silently share a label.

Locked R2-16 retires the DRBG seed-protection key (K4): DRBG state is never
persisted and the DRBG is reseeded on every boot, so there is no at-rest DRBG
secret to wrap. The line stays in the diagram only as a historical reference to
the requirement sketch.

## 3. Root of trust

### 3.1 OTP

- The OTP/eFuse contract is one-way: bits only go 0 → 1; a burn is a bitwise OR
  and an attempt to clear a bit is rejected (`include/pqfw/hal/i_otp.hpp:4-8`).
- Hardware OTP in the MMIO map: 2048 bytes at reserved-window offset 0x800
  (`register_schema.toml:427-434`; `pqforge_hal_regs.hpp:306-307`).
- Host model: `SimOtp` with 512 words (`bsp/sim_host/sim_otp.hpp:19`), exactly
  matching the 2048-byte schema region.
- OTP consumers already in the code, each with a caller-provided word base:
  - `DeviceLifecycle` words 0-2 (lifecycle thermometer, debug lock, production)
    (`include/pqfw/boot/device_lifecycle.hpp:6-26, 50-52`);
  - `AntiRollback` SVN thermometer word (`include/pqfw/boot/anti_rollback.hpp:4-13, 27`);
  - `NvmJournal` floor, 32 words (`include/pqfw/crypto/nvm_journal.hpp:133-135`;
    `src/crypto/nvm_journal.cpp:198-218`).

Locked decision 9 makes OTP the home of the PUF **helper data** and of the
**fallback root key** (the root used when the PUF cannot reproduce). The root
itself is never readable by firmware in either path; only a handle enters the
vault.

**Finding (updated):** the OTP layout now has one owner, `boot::OtpMap`
(`include/pqfw/boot/otp_map.hpp`; resolution 8): 512 B root/helper, 8 × 64 B
domain floors and a 1,024 B pool with claim/enable bitmaps. `DeviceLifecycle`,
`AntiRollback` and `NvmJournal` still take a raw caller-provided word base, so
the enum migration is incomplete and a collision is still a configuration
error with no runtime detector beyond data corruption.
`POST_BOOT_IMPLEMENTATION.md:383-384` says "The OTP word layout is a proposal,
not a frozen contract." **Recommendation:** move every consumer onto an
`OtpMap` region enum (the map exists), with static asserts on the ranges.

### 3.2 PUF

PQFoundry owns the PUF enrollment model: a 32-byte device secret and 64-byte
helper data, states `Unenrolled -> Enrolled -> Locked`
(`pqfoundry/crates/pqfoundry-device/src/puf.rs:11-54, 88-138`). The platform
supplies the PUF algorithm; the crate explicitly does not characterize PUF
entropy, stability or aging (`puf.rs:1-5`). Reproduced secrets are wrapped in
`Zeroizing` (`puf.rs:110-138`).

The firmware has no PUF driver and no PUF HAL interface today (the HAL file
list has no `i_puf.hpp`). Locked decision 9 resolves the root question: the
**PUF-derived root is primary**, with OTP helper data, and the **OTP-stored
root is the fallback** when the PUF cannot reproduce (for example after
aging-related instability). The root secret never leaves the vault; the
firmware still needs `hal::IPuf` with a reproduce-only contract (a plan, not
an implemented interface), and enrollment stays in PQFoundry.

Locked R2-13: the switch to the OTP root is **one-way**, triggered by a
provisioning flag or by repeated unstable boots. Once switched, the PUF path is
never used again, and the switch is recorded in OTP so a reboot cannot undo it.
The instability threshold is not specified in the source (see §11).

### 3.3 Lifecycle fuses

`DeviceLifecycle` is thermometer-coded over three OTP words: lifecycle
(Manufacturing → Provisioned → Operational → RMA → End of Life), debug lock and
production lock (`device_lifecycle.hpp:6-26, 50-52`). Entering Operational
requires the debug fuse burned; production requires the debug lock and at
least Provisioned (`device_lifecycle.hpp:16-23`). A damaged fuse word poisons
the instance and only a zeroize + reset can recover (`:21-23`).

## 4. Key storage

### 4.1 Key slots

`KeySlotTable` is a fixed table of `kMaxKeySlots = 8` handles
(`include/pqfw/config.hpp:50`). Rules measured from the code
(`key_slot_table.hpp:4-8, 31-59`; `key_slot_table.cpp:6-68`):

- handles are one-based; 0 is never valid;
- `Free -> Active -> Retired -> Free`; only a retired slot returns to free;
- `allocate(algorithm)` fills the first free slot;
- `retire(handle)` Active → Retired;
- `release(handle)` Retired → Free (refused for active);
- `lookup(handle)` returns metadata only for Active slots.

**It stores metadata only:** `struct KeySlot { u32 handle; u32 algorithm;
KeySlotState state; }` (`key_slot_table.hpp:25-29`). The key bytes live elsewhere
(the vault / CSP region). That is the correct shape for a real device, where the
vault is hardware.

### 4.2 The key vault

Hardware registers (`register_schema.toml:267-298`):
`KEY_VAULT_DATA` (write-only material), `KEY_VAULT_INDEX`, `KEY_VAULT_COMMIT`,
`KEY_VAULT_STATUS` (READY, COMMITTED, ZEROIZED), `KEY_VAULT_ZEROIZE` (strobe
value 1). `KEY_VAULT_DATA` reads are refused (`bsp/sim_host/sim_mmio.cpp:41-44`).

Vault geometry is **locked** (decision 11): one schema-generated geometry, 8
firmware slots of 64-byte wrapped keys mirrored by 8 hardware vault slots. The
pre-lock host model (4 slots × 8 words, `bsp/sim_host/sim_mmio.hpp:43-44`) is
superseded and must be regenerated from the schema; the earlier mismatch
between 8 firmware handles and 4 hardware slots no longer exists.
`KEY_VAULT_DATA` is one 32-bit register, so a 64-byte key is written as 16
words and then committed. 64 bytes holds `SEED || I` (48 bytes) with room for a
16-byte domain tag.

### 4.3 CSP region

16 KiB dedicated linker region (`.csp_ram`), separate from the 192 KiB RAM
(`docs/MEMORY_MAP.md:9-16`; `include/pqfw/config.hpp:27-28`). On RV32 the PMP
makes it read/write and non-executable (`docs/BOOT_AND_SIMULATION.md:205-209`).
The requirement budgets the same 16 KiB for keys, DRBG state and the journal
MAC key (`FIRMWARE_REQUIREMENTS.md:297-305`).

### 4.4 Zeroization

Three cooperating pieces:

1. `secure_zeroize_bytes` writes `0xAA`, `0x55`, `0x00` per byte through a
   volatile pointer, then a compiler barrier (`include/pqfw/core/zeroize.hpp:21-31`).
2. `ZeroizeController` walks up to `kMaxZeroizeRegions = 16` registered regions
   (`include/pqfw/config.hpp:48`), verifies read-back of every byte, and fails
   the whole walk closed if any region is non-zero
   (`include/pqfw/fips/zeroize_controller.hpp:4-8, 26-73`).
3. `ZeroizeFaultResponder` retires the registered key slots **only after** the
   RAM walk verified every region, then requests a zeroize reset; a failed walk
   is never reported as a zeroize reset (`include/pqfw/app/security_monitor.hpp:4-15, 31-67`;
   `docs/RTL_COSIM_AND_ACCELERATION.md:190-227`).

Hardware-side zeroize: `CSR_CTRL.ZEROIZE` bit or `ZEROIZE_TRIGGER` magic
`0xDEAD55AA` clears the keys in the vault model (`register_schema.toml:83-89, 164-168`;
`bsp/sim_host/sim_mmio.cpp:109-131, 204-215`). `KEY_VAULT_ZEROIZE` does the same
for the vault directly (`register_schema.toml:295-298`).

Locked R2-15 fixes the vault semantics: **one strobe zeroizes all slots, then
each slot is read back and verified; a failed check latches** and is never
reported as a successful zeroize. This mirrors the RAM walk's fail-closed rule
above and must be implemented in both the host model and hardware.

## 5. Key inventory

### 5.1 Table

Status: **I** = implemented in host sim, **P** = partially implemented, **D** =
design only. "Not specified" means the source does not define the mechanism.

| Id | Key | Purpose | Type / size | Storage | Generated / provisioned by | Lifetime | Exportable | Zeroized on | Consumers | Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| K0 | Device root secret | Root of all device keys | 32 B (`puf.rs:12`) | PUF (primary) / OTP root (fallback) + helper | PQFoundry PUF enroll or OTP root burn *(locked 9)* | Device | **No** | Tamper/reset | KEK derivation | D (PQFoundry model only) |
| K1 | Device KEK | Wraps lower keys | 32 B symmetric | Vault | Device (HKDF-SHA-256 from K0) *(locked 10)* | Device | **No** | Tamper/reset | K3, K5, K6, K7 | D |
| K2 | Firmware verification key | Boot trust anchor | Public LMS/HSS/ML-DSA key | OTP digest + image | Build/signing ceremony | Per image | Public | n/a | `ImageVerifier` (`src/boot/image_verifier.cpp`) | I (test vector embedded, `POST_BOOT_IMPLEMENTATION.md:18-93`) |
| K3 | State-journal MAC key | Authenticate journal, device-bound | HMAC-SHA-256 key | Key slot | Provisioning | Device/key | **No** | Tamper/reset | `NvmJournal::mac_slot` (`src/crypto/nvm_journal.cpp:54-73`) | P (test MAC today, `POST_BOOT_IMPLEMENTATION.md:162-169`) |
| K4 | DRBG seed protection | Retired: DRBG state is never persisted | - | - | - | - | - | - | none | Retired *(locked R2-16)* |
| K5 | Attestation key | Sign the measured-boot quote | **Domain-bound key; algorithm from metadata** (LMS/XMSS selected today, h=10) *(R2-7, resolution 1, agility)* | Vault + tree | Derived from root, certified by manufacturer chain *(locked 12)* | Per device | **No** | Tamper/reset | `ISignatureSigner` (`include/pqfw/boot/attestation.hpp:60-78`) | P (host ML-DSA, RV32 LMS test key, `POST_BOOT_IMPLEMENTATION.md:212-252`) |
| K6 | Session/transport key | Protect/authenticate the command channel | Hybrid X25519 + ML-KEM secret | Vault | Ephemeral, bound to the device root *(locked 13, R2-12)* | Per transport session | **No** | Session close/reset | Transport | D (frames are CRC-only today, `POST_BOOT_IMPLEMENTATION.md:291-344`) |
| K7 | Node-store MAC key | Authenticate external node pages | HMAC-SHA-256 | Key slot | Provisioning | Device | **No** | Tamper/reset | Node store (`STATEFUL_TREE_STORAGE.md` §5.6) | D |
| K8 | Image signing key | Produce image signatures | LMS/HSS/ML-DSA private | Off-device (HSM) | Build ceremony | Per release | **No** | n/a | Build tooling | Not on device |
| K9 | Custody backup | Disaster recovery | Quorum-wrapped root/KEK + provisioning records | PQFoundry custody records | Custodian ceremony *(locked 14)* | Custody-defined | **No** (quorum only) | n/a | Restore procedure | D |
| S1 | Leaf index / floor | One-time-signature state | u32[8] + floor | Journal + OTP + counter | Reserve protocol | Key | n/a (not secret, integrity-critical) | Never (must survive) | Journal, SSE | I / P |

### 5.2 Notes on individual rows

- **K2.** The requirement lists the firmware verification key under the KEK.
  A public key needs no confidentiality; what must be protected is its
  integrity. Measured fact: the verifier receives the public key as a parameter
  (`src/app/main_loop.cpp:217-234`), and on RV32 the key is embedded test data
  (`POST_BOOT_IMPLEMENTATION.md:18-30`). **Recommendation:** store a SHA3-256
  digest of the trusted verification key in OTP (one word or more), compare at
  boot, and keep the key itself in ROM or the signed image.
- **K3.** The `IJournalMac` interface keeps the key in a key slot and never
  exposes key bytes to the journal (`nvm_journal.hpp:38-55`). The production
  binding is PQCore HMAC-SHA-256, which the current C ABI does not expose; the
  host tests use a deterministic keyed test MAC (`POST_BOOT_IMPLEMENTATION.md:162-169`).
- **K4.** Retired by locked R2-16: DRBG state is never persisted and the DRBG
  is reseeded on every boot (`drbg_manager.hpp:50-59`;
  `POST_BOOT_IMPLEMENTATION.md:171-210`). There is no at-rest DRBG secret to
  wrap.
- **K5.** The quote body is 80 bytes (`include/pqfw/boot/attestation.hpp:10-17, 37-54`).
  Locked decision 12 makes the attestation key per-device, derived from the
  root and certified by the manufacturer chain; locked R2-7 fixes it as a
  **stateful LMS/XMSS** key. One quote per boot remains a policy
  (`POST_BOOT_IMPLEMENTATION.md:246-252`) and its index must be journaled
  exactly like any other stateful key; see §5.3.
- **K6.** There is no session key mechanism in the source. Frames are
  CRC-32C-protected with a replay window (`include/pqfw/protocol/frame_codec.hpp`,
  `replay_window.hpp`), which is integrity against noise, not authentication
  against an attacker. Locked decision 13 fixes the policy (one ephemeral key
  per transport session, bound to the device root, discarded on close) and
  locked R2-12 fixes the establishment as **hybrid X25519 + ML-KEM**; see §5.5.

### 5.3 Consequence: stateful attestation key (locked R2-7)

The attestation domain is fixed but its algorithm is metadata (crypto-agility resolution). With the currently selected stateful LMS/XMSS key: 

- **Its own index journaling.** The attestation key consumes one one-time leaf
  per quote. It needs its own key id, a reserve-before-sign record, and a burn
  on any failure - exactly the protocol in `STATEFUL_TREE_STORAGE.md` §6. It
  shares the journal arena under a per-key quota *(R2-1)*.
- **Rollback protection.** A rolled-back attestation index permits leaf reuse
  and therefore forged quotes. It is covered by the same floor (OTP + secure
  element counter) as the signing keys.
- **Exhaustion and re-key.** The attestation tree can run out. The exhaustion
  latch and PQFoundry custody re-key *(R2-4)* apply, but re-keying the
  attestation key changes the device identity: the manufacturer certificate
  chain must be re-issued, and an exhausted attestation key retained
  verify-only *(R2-5)* still verifies old quotes. A policy is needed for what
  the device does when attestation is exhausted but signing is not.
- **Certificate chain storage and revocation.** The chain (manufacturer root →
  intermediate(s) → device key) must be stored in NVM or ROM and verified by
  the challenger. Revocation is not defined: an offline device cannot check a
  CRL, so short-lived attestation certificates or a manufacturer-distributed
  revocation list checked by the challenger are the practical options.
- **Capacity.** One leaf per boot is cheap for a large tree, but the index and
  auth path still need a quota; `h=10` gives 1,024 quotes, `h=20` about a
  million.
- **FIPS.** Stateful signing for an approved claim is hardware-restricted
  (`LMS_XMSS.md:6-9, 278-283`); the attestation signer is outside the current
  boundary.
- **Quota:** resolution 1 assigns 4 arena pages at `h=10`
  (`STATEFUL_TREE_STORAGE.md` §10.5); the wear formula
  `ceil(2^h × 3 / 100,000)` needs only 1 page, and the 1,024-quote tree is
  the real limit.

### 5.4 Consequence: secure-element counter (locked R2-11)

Moving the monotonic counter into a tamper-resistant secure element removes the
battery-backed AON counter, but introduces a component and an interface:

- **Bus and protocol.** SPI (resolution 4), a command set
  that supports read and advance-to (never decrement), and a firmware driver.
- **Authenticity of the SE.** If the SoC cannot authenticate the SE, an
  attacker can emulate it and answer with a lower counter. The bus must carry an
  authenticated challenge-response, ideally keyed from OTP, or the counter is
  only as trustworthy as the physical bus.
- **Failure policy.** SE absent, unresponsive or failing its self-test must
  fail closed for signing. The OTP block floor remains a backstop but is not
  exact.
- **Latency.** One SE transaction per reservation can dominate the sign path
  (tens to hundreds of microseconds on a slow bus); it must be measured.
- **Wear.** The SE's counter has its own update endurance. If exact per-
  reservation updates wear it out, a block strategy reopens the rollback window
  - the same trade-off as OTP, now inside a device whose endurance is not
  documented here.
- **Attestation.** Whether the SE itself is attested to the host is open.
- **Proposed command set:** `AUTH_INIT`, `AUTH_FINISH`, `COUNTER_READ`,
  `COUNTER_ADVANCE_TO`, `SE_ATTEST`, `SE_STATUS` - no reset, no decrement; full
  specification in §12.7 and `HARDWARE_INTEGRATION.md` §10.1.

### 5.5 Consequence: hybrid session (locked R2-12)

X25519 + ML-KEM adds a classical primitive:

- **Dependency decision.** PQCore has no X25519 implementation (measured: no
  occurrence of `x25519`/`curve25519` in `pqcore/crates` or `pqcore/docs` on
  2026-12-23). The firmware must adopt one - a vetted crate - which is a new
  third-party dependency, subject to the supply-chain rules and to the
  project's `unsafe` rule (unsafe only in isolated SIMD backend crates).
- **Constant-time requirement.** X25519 implementations must be constant-time;
  a variable-time scalar multiplication leaks the ephemeral secret. This is a
  new CT obligation outside PQCore's existing evidence.
- **Hybrid KDF.** The two shared secrets must be combined, not concatenated
  blindly: HKDF-SHA-256 with a label from the central registry *(R2-14)*,
  binding the transcript (device root identity, nonces, algorithm ids) to
  prevent a downgrade or unknown-key-share attack.
- **FIPS implication.** ML-KEM is a NIST-standard algorithm; X25519 is not in
  the current approved set. The hybrid session must report a non-approved
  indicator (or treat the X25519 half as outside the boundary) and must never
  be described as an approved key-establishment service.
- **Peer authentication.** Hybrid key establishment gives a shared secret; the
  device still has to authenticate to the peer (attestation quote or a signed
  transcript) and the session key must be zeroized on close. When it is held
  in the vault, the per-slot verified zeroize of R2-15 applies.
- **Proposed KDF:** transcript `T = SHA3-256("PQFW/hybrid/v1" || LP(fields))`,
  `PRK = HKDF-Extract(salt=T, IKM=ss_K || ss_X)`,
  `OKM = HKDF-Expand(PRK, info="PQFW/fw/v1/session/hybrid" || T, 32)`; full
  specification in §12.6.

## 6. Wrapping and slot rules

W-1..W-8 are *(proposal)*; the requirement only says each wrapped key carries
purpose, algorithm and generation, and a handle is invalid after zeroize or
reset (`FIRMWARE_REQUIREMENTS.md:294-295`). W-9..W-11 record locked decisions
14, 13 and 10.

1. **W-1 Rank.** A key wraps only lower-rank keys. The KEK is never wrapped.
2. **W-2 Purpose binding.** A wrapped blob header names its purpose, the
   algorithm, the format version, a generation and the key id. A blob used for
   another purpose is rejected, not reinterpreted.
3. **W-3 Generation binding.** A handle is valid only for the (slot,
   generation) pair it was issued for. Any zeroize or reset invalidates all
   handles (`key_slot_table.hpp:4-8`; FR-KEY-02).
4. **W-4 No export.** There is no "unwrap to caller buffer" API. Unwrapping
   loads into a vault slot; the caller gets a handle.
5. **W-5 Algorithm separation.** MAC keys are never used for encryption or
   signing; signing keys are never used as MAC keys. The wrapped blob records
   the purpose and algorithm; a slot is not permanently bound to one algorithm
   and may be reused after retirement (crypto-agility resolution).
6. **W-6 Integrity before use.** A wrapped blob is MACed; a mismatch retires
   the slot and latches, never falls back to another key.
7. **W-7 No secrets in shared memory.** The shared-I/O window "No secrets may
   be stored here" (`register_schema.toml:56-60`); the vault is write-only
   (`:265-269`).
8. **W-8 One owner.** A stateful key has exactly one writer (the SSE or the
   firmware journal, never both) - the single-writer rule from
   `LMS_XMSS.md` §3.2 (ST-4).
9. **W-9 Custody backup.** A backup is quorum-wrapped and held in PQFoundry
   custody records: no single custodian can unwrap it, and a restore is a
   ceremony with an audit record *(locked 14)*.
10. **W-10 Ephemeral sessions.** A session key exists for one transport
    session, is bound to the device root, and is zeroized when the session
    closes *(locked 13)*.
11. **W-11 Labeled derivation.** Every KEK and child derivation is
    HKDF-SHA-256 with an explicit purpose label; a key derived under one label
    is refused under another *(locked 10)*.

### 6.1 Custody backup: requirements and a standards tension

Locked decision 14 creates custody requirements that did not exist before:
threshold quorum over independent custodians, split knowledge (no custodian
holds a whole share), an auditable ceremony chain (PQFoundry records every
step in a SHA3-256 chain, `pqfoundry/docs/architecture.md:44-56`), geographic
separation of shares, a rehearsed restore procedure, and an explicit policy for
what happens if a quorum is lost.

Round 2 fixed the two contested points:

- **Scope (R2-9):** the backup covers the **root/KEK and provisioning records
  only**, never HBS one-time-signature material. This keeps it compatible with
  SP 800-208 §8.1's export restriction (`pqcore/docs/planning/LMS_XMSS.md:53-56`).
- **Quorum (R2-10):** **3-of-5**. At least three of five independent custodians
  must cooperate to unwrap the backup; no single custodian can.

The restore must still never place a stateful key below its floor
(`LMS_XMSS.md` §8.9, rules R1-R4), and the custody records must record who
authorized each restore.

Proposed wrapped-blob header (16 B) followed by ciphertext and a 32-byte MAC:

| Offset | Size | Field |
| ---: | ---: | --- |
| 0 | 2 | magic `0x574B` ("WK") |
| 2 | 2 | purpose id |
| 4 | 2 | algorithm id |
| 6 | 2 | format version |
| 8 | 4 | generation |
| 12 | 4 | key id |
| 16 | var | wrapped key bytes |
| 16+len | 32 | HMAC-SHA-256 tag |

## 7. Lifecycle

### 7.1 Slot state machine (implemented)

```text
  allocate()          retire()             release()
Free --------> Active --------> Retired -----------> Free
  ^                                                    |
  +----------------------------------------------------+
        (lookup() only works in Active)
```

(`key_slot_table.cpp:17-68`.)

### 7.2 Device lifecycle (implemented policy)

`Manufacturing -> Provisioned -> Operational -> RMA -> End of Life`, forward
only, table-driven (`include/pqfw/boot/device_lifecycle.hpp:6-23`,
`src/boot/device_lifecycle.cpp`; `POST_BOOT_IMPLEMENTATION.md:346-381`).
Debug must be locked before Operational; production mode requires debug lock
and at least Provisioned.

### 7.3 Event responses

| Event | Response | Source |
| --- | --- | --- |
| Tamper source active | `TamperMonitor::poll` dispatches `FaultCode::kTamper` through the CFI chain; `FaultHandler` returns zeroize-and-reset | `security_monitor.hpp:4-15, 69-89`; `docs/FAULT_MODEL.md:12-24` |
| Zeroize fault | Zeroize the registered RAM regions, retire key slots only if verified, request zeroize reset; a failed walk latches | `security_monitor.hpp:4-15`; `docs/RTL_COSIM_AND_ACCELERATION.md:223-227` |
| Watchdog expiry | Reset (no zeroize) | `docs/FAULT_MODEL.md:16-20` |
| Reset | Key handles invalid; OTP floor and journal survive | FR-KEY-02, `nvm_journal.hpp:18-24` |
| Journal MAC failure | Slot retired by policy; key unusable | `nvm_journal.cpp:54-61, 101-117` |
| Debug port opened | Tamper source `kDebugPort`; lifecycle refuses debug after lock | `i_tamper.hpp:12-20`; `device_lifecycle.hpp:16-23` |
| RMA | Lifecycle moves forward only; no return to Operational. Key zeroization on RMA entry is a policy requirement *(proposal)*, not implemented | `device_lifecycle.hpp:35-44`; `docs/POST_BOOT_IMPLEMENTATION.md:355-358` |
| End of life | Terminal; OTP cannot be cleared | `i_otp.hpp:4-8` |
| Index exhaustion | Latch, propose re-key; a PQFoundry custody ceremony authorizes and provisions the new key and epoch *(locked 8, R2-4)*; the exhausted key is retained verify-only *(R2-5)* | `STATEFUL_TREE_STORAGE.md` §6.4 |
| Custody restore | Quorum unwrap in a ceremony, restore only at or above the floor, audit record appended *(locked 14)* | `LMS_XMSS.md` §8.9 |

A **zeroize reset** must not clear the monotonic counter or OTP floor *(locked 1)*;
a **power-on reset** reloads them from non-volatile storage
(`HARDWARE_INTEGRATION.md` §6; `LMS_XMSS.md` §8.3).

## 8. Provisioning by PQFoundry

PQFoundry is "the threshold-governed provisioning layer for PQC silicon: the
software path from fab/ATE bring-up to a device that holds a durable signing
identity and an auditable custody record" (`pqfoundry/docs/architecture.md:1-6`).

### 8.1 Device provisioning state machine (implemented in pqfoundry)

| State | Meaning | Allowed next |
| --- | --- | --- |
| Unprovisioned (0) | Nothing enrolled | PufEnrolled |
| PufEnrolled (1) | PUF helper data exists | IndexReady |
| IndexReady (2) | Signing index initialized | Authorized |
| Authorized (3) | Ceremony authorized | Provisioned |
| Provisioned (4) | Complete | terminal (fail rejected) |
| Failed (5) | Maintenance required | Unprovisioned after maintenance |

(`pqfoundry/crates/pqfoundry-device/src/state.rs:11-27, 48-107`.)

### 8.2 Provisioning sequence (from `architecture.md:44-56` plus the device model)

1. Device agent enrolls the PUF and initializes the durable index
   (`agent.rs:59-82`; `puf.rs:94-108`).
2. `pqfoundry-image` validates the PQFW image header and payload digest
   before any provisioning state change; an invalid image must not burn OTP or
   an index (`architecture.md:46-49`).
3. The ATE opens a ceremony with a threshold policy and a canonical
   transcript; custodians submit approvals bound to the transcript digest,
   verified by a callback (`architecture.md:50-53`;
   `pqfirmware/include/pqfw/abi/pqfoundry_wire.hpp:42-77, 96-121`).
4. Quorum counts **distinct** signers; it is not threshold signing
   (`architecture.md:53`).
5. On approval the agent reserves an LMS/XMSS leaf index, signs, then
   commits; failure, abort or power loss burns the index
   (`agent.rs:84-105`; `index.rs:59-110`).
6. Every step is appended to a SHA3-256 hash chain
   (`architecture.md:55-56`).

### 8.3 What provisioning writes and what it must never see

| Item | Written by PQFoundry | Seen by PQFoundry |
| --- | --- | --- |
| PUF helper data (64 B) | Yes (`puf.rs:13-14`) | Yes (public helper) |
| Initial index / OTP floor | Yes (`index.rs:68-79`; `otp.rs:106-122`) | Yes (not secret) |
| OTP budget per key (R2-3) | Yes, computed from height and block size, capped at 256 B | Yes (not secret) |
| Public key(s) / CSR | Yes (`csr.rs:157-221`) | Yes (public) |
| Device root secret | Reproduced into `Zeroizing`, never stored | **No** |
| KEK, journal MAC key, seeds | Loaded into the vault by the device | **No** |
| Attestation private key | Derived on device from the root; the public key is certified by the manufacturer chain *(locked 12)* | **No** (private key) |
| Custody backup records | Yes - quorum-wrapped backup in custody records *(locked 14)* | Custodians only, under quorum |

The trust boundary is explicit: "C caller -> FFI ... untrusted", "Wire ->
device ... CRC and exact length validated, then replay and rollback filters",
"Device -> OTP: OTP bits are one-way; the index counter advances before use and
can never decrement" (`architecture.md:58-67`).

## 9. FIPS boundary implications

1. **The boundary is `pqcore-module` only.** Firmware, HAL, accelerator and OTP
   are outside it and are never described as approved
   (`docs/FIPS_BOUNDARY.md:3-6`; `docs/ROADMAP.md:21`).
2. **Service indicator.** Every pqcore service returns a one-byte indicator
   (0 approved / 1 non-approved) which firmware records and never overrides;
   firmware's own 64-bit indicator uses the opposite polarity for bit 0, with
   one conversion point (`docs/FIPS_BOUNDARY.md:42-55`;
   `include/pqfw/abi/pqcore_ffi.hpp:13-16`). Today PQCore's registry marks no
   service approved, so even standard algorithms report non-approved
   (`docs/ARCHITECTURE.md:101-103`).
3. **Key handling outside the module** (vault, OTP, PUF, KEK) is not covered by
   any approved cryptographic service. Zeroization, slot retirement and tamper
   response are product security requirements (FR-KEY-03/06), not validated
   FIPS services.
4. **DRBG.** Entropy policy belongs to `pqcore-entropy`; firmware only declares
   the source and enforces reseeding (`include/pqfw/crypto/drbg_manager.hpp:4-14`).
   A FIPS claim would need the DRBG and entropy source inside the validated
   module and a frozen operational environment (`docs/FIPS_BOUNDARY.md:77-81`).
5. **Stateful signing.** SP 800-208 §8.1 restricts approved key generation and
   signing to hardware cryptographic modules (`pqcore/docs/planning/LMS_XMSS.md:6-9, 278-283`).
   The device's LMS/XMSS signer therefore has to be inside a hardware module
   for any approved claim; the software signer is a non-approved development
   feature.
6. **What a claim would require:** a validated module boundary, a frozen module
   version and operational environment, SP 800-90B entropy evidence owned by
   `pqcore-entropy`, CMVP testing and a certificate. None exists
   (`docs/FIPS_BOUNDARY.md:77-81`).
7. **Custody backup and attestation certification.** A quorum-wrapped backup
   *(locked 14, R2-9, R2-10)* and a manufacturer-certified, stateful attestation
   key *(locked 12, R2-7)* add key-custody and certificate-chain concerns that a
   future FIPS/CC evaluation must address; they do not create or support any
   claim today.
8. **Hybrid session (R2-12, resolution 5).** X25519 is not in the current
   approved set. A hybrid X25519 + ML-KEM key establishment must not be
   described as an approved service; the ML-KEM half is standardized, the
   X25519 half is not covered by the existing approved algorithms, and PQCore
   does not implement it. The X25519 implementation lives in the firmware
   transport layer, outside the FIPS boundary.

## 10. Threat model

| Threat | Mitigation in this design | Residual |
| --- | --- | --- |
| NVM readout | Keys never in NVM; journal holds index and public auth paths (`FIRMWARE_REQUIREMENTS.md:257-267`) | Tree nodes are secret-derived; node store must be MACed and access-controlled |
| NVM rollback | Device-bound MAC + generation + max(OTP floor, hardware counter) *(locked 1)* | OTP block window only if the counter is absent; counter retention is the remaining risk |
| Device cloning | PUF/OTP-bound MAC key, per-device provisioning (`FIRMWARE_REQUIREMENTS.md:265`) | A clone with the same PUF+OTP defeats software; attestation needed |
| Fault on comparator | Redundant copies + CFI (`journal_handoff.cpp:28-78`) | Physical FI resistance belongs to hardware |
| Fault on key slot / zeroize | Read-back verify, fail closed (`zeroize_controller.hpp:4-8`) | No hardware FI evaluation exists |
| Debug port | Lifecycle debug lock before Operational (`device_lifecycle.hpp:16-23`) | eFuse physics unvalidated |
| Key extraction via logs | No key material in logs; pqtrace rejects secret field names (`pqtrace.md:95-120`) | Developer discipline |
| Power loss during provisioning | Reserve-burn-commit, torn record rejected (`index.rs:1-6`; `nvm_journal.cpp:254-333`) | Model-level only |
| Supply-chain key substitution | Public key digest in OTP + signed image (proposal) | Not implemented |
| Custody backup exposure | 3-of-5 quorum wrapping, split knowledge, audited ceremony; scope is root/KEK and records only *(R2-9, R2-10)* | Three colluding custodians; share loss; restore policy untested |
| Backup rollback | Restore below the floor must be refused (`LMS_XMSS.md` §8.9 R1) | Requires the floor to survive restore (counter/OTP) |
| Attestation key impersonation | Per-device derived key + manufacturer certificate chain *(locked 12)* | Chain storage and revocation policy not defined |
| Attestation index rollback/exhaustion | Same journal + floor as signing keys *(R2-7)* | Exhaustion stops attestation before signing; certificate re-issue on re-key |
| Secure-element emulation | Authenticated SE challenge-response (proposal) | If the bus is unauthenticated, a fake SE can replay a lower counter |
| X25519 side channel | Constant-time implementation required (proposal) | No CT evidence exists for a new classical primitive |
| Vault zeroize failure | Per-slot readback, sticky latch *(R2-15)* | Latched device is unusable until reset; no hardware verification yet |

## 11. Open questions

Resolved by the 2026-12-23 lock (round 1): root mechanism (Q1, decision 9),
KEK KDF (Q2, decision 10), vault geometry (Q3, decision 11), attestation key
root (Q4, decision 12), session key (Q5, decision 13), key backup (Q6, decision
14).

Resolved by round 2: OTP budget (R2-3), re-key ownership and exhausted-key
retention (R2-4/R2-5), attestation key is stateful (R2-7), custody scope and
quorum (R2-9/R2-10), PUF fallback (R2-13), HKDF label registry (R2-14), vault
zeroize verification (R2-15), DRBG state (R2-16).

Remaining and new questions after the engineering resolutions (§13):

1. **X25519 dependency (R2-12, resolution 5).** The location is resolved
   (firmware transport, outside the FIPS boundary); the exact vetted, audited
   implementation still needs owner sign-off, and the hybrid KDF combiner
   needs approval.
2. **Attestation certificate chain (R2-7).** The key is `h=10`; where the
   manufacturer chain is stored, how it is verified and how it is revoked
   offline are still open.
3. **Secure-element part (R2-11, resolution 4).** SPI + HMAC mutual
   authentication is the default design; the actual part is a procurement
   decision needing owner sign-off, and failure policy/latency/endurance are
   still to be defined with it.
4. **Custody operations (R2-10).** Share locations, restore procedure and the
   policy when a quorum is lost.
5. **PUF measurement procedure (R2-13, resolution 6).** `R`/`B` are measured
   per device; how they are measured and what pass criteria apply is open.
6. **h=25 in the constrained profile.** Signing there is verify-only by design
   (resolution 3); the extended 1,280-page profile signs it. No demonstration
   is pending; the remaining choice is the product default profile
   (`STATEFUL_TREE_STORAGE.md` §12).
7. **Wear-counter reporting.** The SSE owns the counters; the exact MMIO shape
   is proposed in `HARDWARE_INTEGRATION.md` §11.

Resolved by the engineering resolutions: attestation height (1), arena and
split (2), h=25 signing support (3), wear-counter ownership (7), OTP map
ownership (8), OTP key count and block sizing (9), BDS charging (10), PUF
`R`/`B` values (6), exhausted-key retention (8).

## 12. Proposed resolutions (needs owner sign-off)

These proposals close the remaining technical questions from round 2. They are
**not** locked decisions and need owner sign-off.

### 12.1 PUF instability threshold

**Owner resolution (6):** `R` and `B` are **measured per device at
provisioning and stored in OTP**; no fixed default is chosen here.

What a measurement procedure would record (proposal, needs sign-off): repeat
reproduction `M` times per boot across a few power cycles, estimate the
per-attempt failure probability `p̂`, then choose `R` (attempts per boot) and
`B` (consecutive failed boots before the one-way switch) so that the
false-positive probability `p̂^(R·B)` is far below the false-negative cost.
The trade-off is unchanged: a false positive is irreversible and loses the
primary root, while a false negative costs one more boot. `R`/`B` and the
measured `p̂` are provisioning metadata, not constants.

### 12.2 HKDF label registry

**Proposal:**

- One table in `include/pqfw/crypto/hkdf_labels.hpp`:
  `struct HkdfLabel { const char* name; const char* label; };` in a single
  `constexpr` array.
- Format: `PQFW/<component>/v<major>/<purpose>[/<subpurpose>]` - lowercase
  ASCII, hyphen-separated tokens, at most 64 bytes, no NUL. Examples:
  `PQFW/fw/v1/kek`, `PQFW/fw/v1/journal-mac`, `PQFW/fw/v1/attestation`,
  `PQFW/fw/v1/session/hybrid`.
- Uniqueness: a `constexpr` pair-wise comparison plus `static_assert` rejects
  duplicates at compile time, and a host unit test asserts the table is
  sorted, unique and non-empty.
- Ownership: the pqfirmware crypto maintainer approves additions in review.
  Other repositories use their own prefix (`PQFD/`, `PQCV/`) so cross-repo
  collisions are impossible; a shared label must be registered in both tables.
- The major version changes only for an incompatible derivation change.

### 12.3 Vault zeroize hardware semantics

**Proposal:**

- New register `KEY_VAULT_ZEROIZE_STATUS` at key-vault offset `0x014` (the
  `KeyVaultBlock` has 4,076 reserved bytes after 0x010, so no existing offset
  moves).
- Bits: `0-7 SLOT_EMPTY[8]`, `8 ZEROIZE_DONE`, `9 VERIFY_FAILED`, `10 BUSY`,
  `16-23 SLOT_PRESENT[8]`.
- Protocol: firmware writes `KEY_VAULT_ZEROIZE = 1` → hardware sets `BUSY` →
  overwrites each present slot internally with `0xAA`, `0x55`, `0x00` → reads
  each slot back → publishes `SLOT_EMPTY` → sets `ZEROIZE_DONE` or
  `VERIFY_FAILED`. Firmware polls, never busy-waits unbounded (a bounded loop
  with a timeout that latches).
- "Empty" per slot means: all 64 bytes read `0x00`, the commit flag is clear
  and the slot state is Invalid. Firmware never reads key bytes; it reads only
  the status bitmap.
- `VERIFY_FAILED` is sticky until reset and blocks every key lookup and every
  signature. Firmware requests a zeroize reset.
- Firmware retires its handles only after `ZEROIZE_DONE` with every present
  slot empty. After zeroize, `KEY_VAULT_DATA/INDEX/COMMIT` are ignored until
  reset.

### 12.4 DRBG reseed-every-boot entropy failure policy

**Proposal:**

- Boot instantiates the DRBG only when the source reports `kReady`. Bounded
  retries (for example three reads with a timeout), then latch.
- If the source is unhealthy at boot, the device enters a restricted mode:
  signature **verification** and read-only/transport commands continue; key
  generation, signing (including attestation and LMS/XMSS signing) and random
  bytes are refused. There is no fallback RNG and no deterministic seed.
- A reseed failure (every boot, and after the 64-request window) latches,
  zeroizes the DRBG state and refuses the same operations. Verification
  continues.
- The state is reported through a status command and the non-approved service
  indicator. A reset is required to retry; no infinite retry loop.
- Rationale: LMS signing needs an approved RBG (`LMS_XMSS.md:233-234`), and
  the firmware's no-fallback rule is explicit (`drbg_manager.hpp:10-14`).

### 12.5 Custody share locations and restore procedure (3-of-5)

**Proposal:**

- Five Shamir shares, one custodian each, at most one share per site or legal
  entity, at least three distinct jurisdictions or an equivalent separation.
- Offline media only (HSM-backed tokens or sealed smartcards), each share
  encrypted under a custodian-held factor; no cloud copy of a share.
- Custodian replacement and share rotation are documented ceremonies; a share
  commitment can be checked without reconstructing the secret.
- Restore: three custodians plus an independent witness; verify the ceremony
  transcript and the backup's recorded floor; unwrap in an HSM or a dedicated
  offline provisioning station, never a general-purpose laptop; refuse any
  restore below the device floor; provision the device; append the audit
  record; re-seal the shares; destroy the plaintext.
- Rehearse at least annually into a scratch device and time the procedure.
- Losing two shares is survivable; losing three makes the backup
  unrecoverable - record that consequence.

### 12.6 External interface: hybrid X25519 + ML-KEM session KDF

**Owner resolution (5):** X25519 does not belong in PQCore (no third-party
crypto in library crates, and no X25519 in the approved set). The hybrid
session is implemented in the **firmware transport layer** with a vetted,
audited X25519 implementation that carries its own constant-time evidence,
**outside the FIPS boundary**. The exact implementation choice is
**owner sign-off required**. The hybrid KDF stays as recorded below.

**Proposal** (the protocol details are still owner-reviewable; this is the
minimum specification an implementer needs):

```text
DOMAIN = ASCII "PQFW/hybrid/v1"
LP(x)  = u16_be(len(x)) || x

Inputs per session:
  eph_pk_A, eph_pk_B   X25519 ephemeral public keys (32 B each)
  mlkem_ek (1184 B), mlkem_ct (1088 B)   via pqcore_mlkem768_*
  nonce_A, nonce_B     fresh 32-byte nonces
  pk_device           device static public key (from the attestation cert)

Transcript:
  T = SHA3-256(DOMAIN || LP(eph_pk_A) || LP(eph_pk_B) ||
               LP(mlkem_ek) || LP(mlkem_ct) ||
               LP(nonce_A) || LP(nonce_B) || LP(pk_device))

Shared secrets:
  ss_X = X25519(eph_sk_self, eph_pk_peer)     32 B; abort if all zero
  ss_K = ML-KEM-768 shared secret              32 B

Combiner:
  PRK = HKDF-Extract(salt = T, IKM = ss_K || ss_X)      // fixed order
  OKM = HKDF-Expand(PRK, info = LABEL || T, 32)
  LABEL = "PQFW/fw/v1/session/hybrid"

Confirmation:
  mac_A = HMAC-SHA-256(OKM, "A" || T); mac_B = HMAC-SHA-256(OKM, "B" || T)
```

Rejection rules: abort on an all-zero X25519 output (low-order point), any
length mismatch, a missing ML-KEM half, or a replayed transcript (fresh nonces
are mandatory). There is no fallback to a single KEM. Device authentication is
a separate step: an attestation quote over `T` costs one stateful attestation
leaf **per session**, so the recommended shape is to attest a per-boot static
key once and authenticate sessions under it.

### 12.7 External interface: secure-element command set

**Owner resolution (4):** the default design is a **SPI** tamper-resistant
secure element with **mutual authentication** using a device-unique
**symmetric** key provisioned in OTP and an **HMAC challenge-response** - not
certificate-based. No part is purchased yet, so this is **owner sign-off
required** (procurement).

**Proposal** (the exact part is still open):

| Command | Input | Output | Rules |
| --- | --- | --- | --- |
| `AUTH_INIT` | host nonce (16 B) | SE nonce (16 B) | opens a session |
| `AUTH_FINISH` | MAC over the transcript | ok + session id | mutual authentication; failure is fatal |
| `COUNTER_READ(domain)` | domain id | u64 value + MAC | MAC covers domain, value and session |
| `COUNTER_ADVANCE_TO(domain, target)` | domain id, u64 target | new value + MAC | refuse target < current; refuse target > current + plausibility window |
| `SE_ATTEST` | nonce | signed {SE id, counter, health, wear} | optional; needs an SE identity key |
| `SE_STATUS` | - | health, wear, version | |

The SE keeps one counter range per domain; a single global counter is
insufficient. There is **no reset and no decrement command**. Failure behavior:
any timeout, CRC error or MAC mismatch fails closed (no signing, latch), and
the firmware never accepts an unauthenticated counter value. The SE identity must be
authenticated by the SoC, otherwise a fake SE can replay a lower counter.

## 13. Engineering resolutions (2026-12-23, owner may override)

| # | Resolution | Consequence here |
| ---: | --- | --- |
| 1 | Attestation key `h = 10`, one page per 10,000 signatures of quota | K5 tree height is fixed; quota 4 pages |
| 2 | Arena 256 pages; split boot 8, attestation 4, signing 48 × 4, spare 52 | The attestation quota fits |
| 3 | Constrained profile signs to `h = 20`; extended profile (1,280 pages) signs all sets | The key inventory can use every SP 800-208 set in the extended profile |
| 4 | SE: SPI, HMAC mutual auth with an OTP symmetric key, not certificate-based; **owner sign-off required** (procurement) | §12.7 updated |
| 5 | X25519 in the firmware transport layer, vetted audited implementation with CT evidence, outside the FIPS boundary; **owner sign-off required** for the exact implementation | §12.6 updated |
| 6 | PUF `R`/`B` measured per device at provisioning, stored in OTP | §12.1 updated |
| 7 | Wear counters in the SSE; firmware reads and reports | No firmware-owned quota counters |
| 8 | One `otp_map` module owns OTP; PQFoundry provisions it; terminal exhausted record kept, secrets erased | §5.3 retention clarified |
| 9 | At most seven OTP-floored stateful keys (superseded by per-domain OTP) | OTP is owned by domains, not keys |
| 10 | BDS charging `U = 3` | Wear arithmetic unchanged in total |

Still needing owner sign-off: the secure-element part, the exact X25519
implementation, the PUF measurement procedure and the custody operational
details.

## 14. Crypto-agility resolution (2026-12-23, owner may override)

| # | Resolution | Consequence here |
| ---: | --- | --- |
| 1 | OTP per security domain (boot, attestation, signing, recovery, reserved); one floor and one SE counter range per domain | The OTP map is a 512 B domain table + 512 B root/helper + 1,024 B pool |
| 2 | Re-key stays in the domain; no new OTP allocation | The eighth-key problem disappears; the old key is verify-only |
| 3 | Domain table + reserved pool; new domains claimed by burning an enable bit | 8 entries now, 15 more from the pool (23 domains; the pool's first two words are bitmaps) |
| 4 | Algorithm agility in metadata; vault slots reused; PQCore registry is truth | A new algorithm needs firmware + a metadata id, not OTP or register changes |
| 5 | SSE exposes `STS_DOMAIN_SELECT` + the selected domain's `STS_FLOOR` | No per-key floor registers; fail closed on domain mismatch |
| 6 | Attestation is a domain, not a fixed algorithm | R2-7's LMS/XMSS choice becomes metadata; ML-DSA is possible where supported |
| 7 | Hybrid session ids from metadata, no downgrade | X25519/ML-KEM ids bound in the transcript |

Consequences:

- **Key vault:** slots are reusable across algorithms after retirement; the
  wrapped blob's purpose/algorithm/generation is authoritative.
- **Attestation key:** the domain owns the floor and the certificate chain; the
  algorithm can change by metadata, and a re-key re-issues the certificate.
- **Hybrid session:** the algorithm ids are negotiated from metadata and the
  transcript binds them; a missing half or unknown id is rejected.

## 15. Software path implemented (2026-12-23, host simulation)

The provisioning software path now exists and is tested. It is a model, not
silicon: no PUF, secure element or OTP hardware is attached.

| Component | Where | What it does |
| --- | --- | --- |
| `hal::IPuf` + `PufSim` | `include/pqfw/hal/i_puf.hpp`, `bsp/sim_host/sim_puf.*` | SRAM-startup response from a per-instance seed, configurable bit-error rate, repetition-code helper data, reconstruction threshold, `R` retries and the `B`-boot one-way fallback latch. `PufConfig` has no defaults: `R`, `B`, threshold and noise are measured inputs. |
| `hal::ISecureElement` + `SecureElementSim` | `include/pqfw/hal/i_secure_element.hpp`, `bsp/sim_host/sim_secure_element.*` | Per-domain monotonic counters (boot, attestation, signing, recovery, reserved), mutual HMAC challenge-response over `hal::ISeMac`, persistent counter store, rollback/OTP-floor/auth-failure latches, no decrement and no reset. |
| `boot::OtpMap` | `include/pqfw/boot/otp_map.hpp`, `src/boot/otp_map.cpp` | The single OTP layout: 512 B root/helper, 8 x 64 B domain floors, 1024 B reserved pool (two control words hold the claim/enable bitmaps and the provisioning-complete flag). Claim/enable/read/write with one-way semantics. |
| `bsp::MmioOtp` | `bsp/common/mmio_otp.hpp/.cpp` | `hal::IOtp` over an MMIO window, host-tested over `SimMmio`; the same register contract a real SoC exposes. |
| `crypto::hkdf_sha256` | `include/pqfw/crypto/hkdf.hpp`, `src/crypto/hkdf.cpp` | HKDF-SHA-256 over an injected HMAC plus the central label registry (`kek`, `journal-mac`, `attestation`, `vault-wrap`, `se-auth`) with a compile-time uniqueness assert. |
| `boot::Provisioning` | `include/pqfw/boot/provisioning.hpp`, `src/boot/provisioning.cpp` | PUF root (OTP helper, one-way OTP fallback) -> KEK -> journal MAC and attestation keys into the vault -> public digest export -> complete flag -> lifecycle Provisioned. Resumable, idempotent, refuses de-provisioning and refuses after Operational. |

Evidence: `make -f Makefile.pqfw test` -> 5,555 checks in the current suite
(count updated 2026-12-23). The green run recorded for this section was 4,638
checks, 0 failures; the current main re-gate reports 7 failures in
`tests/unit/test_key_service.cpp` while the re-gate is still running
(`REMAINING_WORK.md`, pqfirmware). The
provisioning test covers the happy path, power loss before every step, the PUF
error threshold and OTP fallback, the SE tamper matrix (wrong key, rollback,
OTP-floor mismatch, invalid domain, unauthenticated access, domain isolation),
the journal-record floor mismatch (`check_domain_binding`), OTP one-way writes,
vault zeroization on failure and public-only export.

Limits: the HKDF/HMAC and hash are injected and the host tests use
deterministic stand-ins that are explicitly not cryptography; the attestation
public value is a digest of a derived seed, not a certificate chain; the SE is
not connected. Hardware prerequisites and the characterization/ceremony
procedure are in `docs/HIL_PLAN.md` section 4.4.

## 16. Non-claims

No hardware has been tested; no PUF, OTP, tamper or side-channel behaviour has
been measured. No FIPS 140-3, CC, EUCC or MISRA compliance is claimed. The
key hierarchy above rank 2 is a proposal, not an implemented feature. The host
models (`SimOtp`, `SimMmio` vault, `SimTamper`, `SimReset`) are functional
models, not eFuse, PUF or secure-element physics.
