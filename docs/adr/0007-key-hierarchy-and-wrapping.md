# ADR 0007: Key hierarchy and wrapping

## Status

Accepted by the owner on 2026-12-23 (locked decisions 9-14). `KeySlotTable`,
the key-vault registers, the zeroize controller and the tamper wiring exist in
host simulation; the KEK, PUF root and wrapping do not. No hardware has been
tested; no FIPS, CC, EUCC or MISRA compliance is claimed.

## Locked decisions (2026-12-23)

| Locked decision | Consequence |
| --- | --- |
| PUF-derived root with OTP helper data; OTP-stored root as fallback (9) | Two root paths, PUF first; helper and fallback root live in OTP; the switch is one-way (R2-13) |
| KEK KDF: HKDF-SHA-256 with explicit purpose labels (10) | Every derivation names its purpose; labels are part of the blob header |
| Vault: one schema-generated geometry, 8 firmware slots of 64-byte wrapped keys mirrored by 8 hardware vault slots (11) | 16 words per slot write; no more 8-vs-4 mismatch |
| Attestation key: per-device, derived from the root, certified by the manufacturer chain (12) | Certificate chain must be stored and verified |
| Session keys: ephemeral per transport session, bound to the device root, discarded on close (13) | No long-term transport key; establishment protocol still needed |
| Key backup: quorum-wrapped backup in PQFoundry custody records (14) | Custody, split knowledge and restore ceremony are requirements; see the SP 800-208 tension |

These close the old open questions on root mechanism, KDF, vault geometry,
attestation-key root, session key and backup.

Round 2 (2026-12-23), `R2-n`:

| Id | Locked decision | Consequence |
| ---: | --- | --- |
| R2-3 | OTP budget per set, capped at 256 B per key, recorded at provisioning | Per-key floor budget is part of key metadata |
| R2-4 | Re-key by PQFoundry custody ceremony | The device cannot self-re-key |
| R2-5 | Exhausted key retained verify-only | Verification material survives |
| R2-7 | Attestation key is stateful LMS/XMSS | Own journaling, rollback, exhaustion/re-key, cert chain and revocation (see below) |
| R2-9 | Backup scope: root/KEK and provisioning records only, never HBS material | Compatible with SP 800-208 §8.1 |
| R2-10 | Custody quorum 3-of-5 | Three of five custodians must cooperate |
| R2-11 | Counter in a tamper-resistant secure element | New external component and interface (see below) |
| R2-12 | Session establishment: hybrid X25519 + ML-KEM | New classical dependency and hybrid KDF (see below) |
| R2-13 | PUF fallback is a one-way switch | The OTP root path is permanent once taken |
| R2-14 | HKDF labels: one central const table with a uniqueness test | No ad-hoc labels |
| R2-15 | Vault zeroize: one strobe, per-slot readback, latch on failure | Verified zeroize |
| R2-16 | DRBG state never persisted; reseed every boot | K4 is retired |

## Context

The device needs a root that malware cannot rewrite, several purpose-specific
keys, and a rule that secrets never leave the protected region. The
requirement gives the sketch: OTP/PUF root → KEK → firmware verification key,
state-journal MAC key, DRBG seed protection, attestation key, session/transport
keys, with "only public keys and digests leave the CSP region" and "each
wrapped key carries its purpose, algorithm and generation; a handle is invalid
after zeroize or reset" (`FIRMWARE_REQUIREMENTS.md:282-295`).

What exists:

- `KeySlotTable`: 8 one-based handles, `Free -> Active -> Retired -> Free`,
  metadata only, no key bytes (`include/pqfw/crypto/key_slot_table.hpp:4-8, 25-59`).
- Key-vault MMIO registers with write-only data, commit, status and zeroize
  (`register_schema.toml:267-298`); the pre-lock host model has 4 slots × 32 B
  (`bsp/sim_host/sim_mmio.hpp:43-44`).
- A 16 KiB CSP linker region (`docs/MEMORY_MAP.md:9-16`).
- Zeroization with read-back verification and fail-closed semantics
  (`include/pqfw/fips/zeroize_controller.hpp:4-8`; `include/pqfw/core/zeroize.hpp:21-31`).
- Tamper → fault → zeroize → reset wiring
  (`include/pqfw/app/security_monitor.hpp:4-15`).
- PQFoundry's PUF enrollment model (32-byte secret, 64-byte helper) and
  provisioning state machine
  (`pqfoundry/crates/pqfoundry-device/src/puf.rs:11-54, 88-138`;
  `state.rs:11-27, 48-107`).

## Decision

1. **Hierarchy:** PUF-derived root (OTP helper data) with an OTP-stored root as
   fallback → KEK → purpose-bound child keys, as in
   `docs/plans/KEY_MANAGEMENT.md` §2. The fallback switch is **one-way**
   *(R2-13)*: once taken (provisioning flag or repeated unstable boots) the PUF
   path is never used again and the switch is recorded in OTP.
2. **The KEK never leaves the vault** and wraps only lower-rank keys. It is
   derived with **HKDF-SHA-256 and explicit purpose labels** from a
   central const registry with a uniqueness test *(R2-14)*.
3. **Handles, not pointers:** callers receive a generation-checked `u32`
   handle; key bytes only ever live inside the vault/CSP region.
4. **Wrapped blobs are purpose-, algorithm- and generation-bound** by a header
   (`KEY_MANAGEMENT.md` §6). A blob used outside its purpose is rejected.
5. **No unwrap-to-caller-buffer API.** Unwrapping loads a vault slot. A
   quorum-wrapped custody backup is not a caller buffer: it is unwrapped in a
   ceremony under W-9, covers only root/KEK and provisioning records *(R2-9)*,
   and requires a 3-of-5 custodian quorum *(R2-10)*.
6. **Zeroize on tamper/reset:** slot retirement happens only after the RAM
   zeroize walk verifies, then a zeroize reset is requested
   (`security_monitor.hpp:4-15`). Vault zeroize is one strobe followed by
   per-slot readback; a failed check latches *(R2-15)*. The secure-element
   counter *(R2-11)* is not cleared by that reset.
7. **Public keys and digests only** leave the CSP region; the firmware
   verification key's integrity is anchored by an OTP digest.
8. **Provisioning by PQFoundry:** PUF helper, initial index, public material,
   attestation certificate and ceremony audit are written by the ATE; private
   seeds and the KEK are never seen by it
   (`pqfoundry/docs/architecture.md:44-67`).

## Consequences

Positive:

- A compromise of one child key does not expose the root or the other
  children, and a stolen NVM image contains no key material.
- Purpose binding prevents cross-protocol key reuse (for example using the
  attestation key as a journal MAC key).
- The model maps directly onto a hardware vault: the table and handles stay in
  firmware, the bytes move into hardware.
- The PUF-first root with an OTP fallback keeps the device usable if the PUF
  ages out, at the cost of a weaker fallback.

Negative:

- Availability: with no key export (SP 800-208 §8.1,
  `LMS_XMSS.md:53-56`), a lost device means lost signing capability - except
  through the custody backup, whose scope is discussed below.
- Many keys share one 16 KiB CSP region and an 8-slot table; slot exhaustion
  is a hard failure, not a fallback.
- The OTP fallback root is permanent and cannot be rotated.
- A certificate chain for the attestation key must be stored, parsed and
  verified, which is new code and new attack surface.
- The session algorithm is locked (hybrid X25519 + ML-KEM, R2-12) but its
  protocol details are not designed yet, and X25519 is a new dependency.
- Custody backup adds organizational risk: custodian collusion, share loss,
  stale restore, and a policy for what exactly is backed up.

- The stateful attestation key *(R2-7)* has its own index journal, floor and
  exhaustion/re-key cycle; an attestation-tree exhaustion can stop attestation
  while signing continues.
- The secure-element counter *(R2-11)* adds a component whose bus must be
  authenticated and whose failure policy must fail closed.
- The hybrid session *(R2-12)* adds X25519, which PQCore does not implement,
  plus a hybrid KDF and a new constant-time obligation.
- Reseeding the DRBG on every boot *(R2-16)* makes boot depend on a healthy
  entropy source.

### Attestation key is stateful (R2-7)

Choosing LMS/XMSS over stateless ML-DSA means the attestation key consumes one
one-time leaf per quote. It needs its own journal id, reserve-before-sign and
burn-on-failure, rollback protection through the same floor, an
exhaustion/re-key path (the custody ceremony of R2-4), and a policy for what
happens when attestation exhausts before signing. Re-keying changes the device
identity, so the manufacturer certificate chain must be re-issued. The chain
must be stored and verified, and revocation must be defined (offline devices
cannot check a CRL; short-lived certificates or a challenger-side revocation
list are the practical options). Details: `docs/plans/KEY_MANAGEMENT.md` §5.3.

### Counter in a secure element (R2-11)

The monotonic counter moves from the SoC to a tamper-resistant secure element.
Consequences: a bus and protocol, an authenticated SE identity (otherwise the
SE can be emulated and a lower counter replayed), a fail-closed policy when the
SE is absent, per-reservation latency, the SE's own wear limit, and the
question whether the SE itself is attested. Details:
`docs/plans/KEY_MANAGEMENT.md` §5.4.

### Hybrid session (R2-12)

X25519 + ML-KEM requires a new X25519 dependency: no X25519 exists in PQCore
(measured, no occurrence in `pqcore/crates` or `pqcore/docs` on 2026-12-23).
The hybrid KDF must bind both shared secrets and the transcript (HKDF-SHA-256
with a registry label), the X25519 implementation must be constant-time, and
the session must report a non-approved indicator because X25519 is outside the
current approved set. Details: `docs/plans/KEY_MANAGEMENT.md` §5.5.

## Backup scope and the SP 800-208 tension

Locked decision 14 approves a quorum-wrapped backup, and round 2 fixes its
scope and quorum: **root/KEK and provisioning records only, never HBS
one-time-signature material** *(R2-9)*, under a **3-of-5** custodian quorum
*(R2-10)*. That scope is compatible with SP 800-208 §8.1's export restriction
(`LMS_XMSS.md:53-56`) and with this ADR's rule 5 (no caller-buffer export). A
restore must never place a stateful key below its floor (`LMS_XMSS.md` §8.9
R1-R4), and the backup must be audited in the PQFoundry hash chain and
rehearsed before it is relied on.

## Alternatives considered and rejected

1. **Flat key store at fixed addresses.** Rejected: no purpose binding, no
   generation, and a stray pointer can read any key.
2. **MAC-only keys (integrity without confidentiality).** Rejected: the
   journal MAC key and the seeds would be readable from storage; the
   requirement forbids key material in NVM (`FIRMWARE_REQUIREMENTS.md:262-263`).
3. **Exportable seeds with a plain backup file.** Rejected: SP 800-208
   restricts private-key export (`LMS_XMSS.md:53-56`), and an export path
   defeats the non-exportable root. The approved custody backup is a
   ceremony-held, quorum-wrapped artifact, not an exportable file.
4. **Software-only keys in RAM.** Rejected: lost on reset and outside the CSP
   region rule (FR-KEY-01).
5. **PUF-only root with no OTP.** Rejected by locked decision 9: the OTP root is
   the fallback, and PUF stability is not characterized (`puf.rs:1-5`).
6. **OTP-only root with no PUF.** Rejected by locked decision 9: the PUF is
   primary; an OTP root is one-way and cannot be rotated.
7. **Unlabeled KDF calls.** Rejected by locked decision 10: domain separation
   must be explicit.
8. **Stateless ML-DSA attestation key.** Rejected by locked R2-7: the owner
   chose a stateful LMS/XMSS key, accepting the journaling and exhaustion cost.
9. **Battery-backed AON counter.** Rejected by locked R2-11: a secure element
   holds the counter instead.
10. **Pure ML-KEM session establishment.** Not chosen: locked R2-12 requires
    the hybrid with X25519, at the cost of a new classical dependency.
11. **Persisting DRBG state.** Rejected by locked R2-16: reseed every boot.

## Engineering resolutions (2026-12-23, owner may override)

- Attestation key height is **`h = 10`** (resolution 1); it consumes the shared arena under an SSE-owned quota.
- Secure-element default: SPI, HMAC mutual authentication with a device-unique symmetric OTP key, not certificate-based; the part is **owner sign-off required** (resolution 4).
- X25519 lives in the firmware transport layer with its own CT evidence, outside the FIPS boundary; the exact implementation is **owner sign-off required** (resolution 5).
- PUF `R`/`B` are measured per device at provisioning and stored in OTP (resolution 6); one `otp_map` module owns OTP (resolution 8); OTP is per domain (resolution 9, superseded in shape by the crypto-agility resolution: keys consume no OTP).

### Crypto-agility resolution (2026-12-23, owner may override)

- Keys are organized into domains (boot, attestation, signing, recovery, reserved); re-keying stays in the domain and consumes no OTP.
- The vault slot is a container, not an algorithm binding; the wrapped blob's purpose/algorithm/generation is authoritative.
- The attestation key is a domain-bound key whose algorithm is metadata; the certificate chain follows the current key.
- Hybrid session algorithm ids are negotiated from metadata and bound in the transcript with no downgrade.

## Proposed resolutions (needs owner sign-off)

- PUF switch threshold: 3 retries per boot, switch after 3 consecutive failed boots (false-positive probability `p^9`), configurable at provisioning *(superseded by resolution 6: `R`/`B` are measured per device and stored in OTP, with no fixed default)*: `KEY_MANAGEMENT.md` §12.1.
- HKDF label registry format, ownership and compile-time uniqueness test:
  `KEY_MANAGEMENT.md` §12.2.
- DRBG reseed-every-boot failure policy (restricted mode, no fallback):
  `KEY_MANAGEMENT.md` §12.4.
- Custody share locations and 3-of-5 restore procedure:
  `KEY_MANAGEMENT.md` §12.5.
- Hybrid X25519 + ML-KEM KDF specification (transcript, combiner, labels):
  `KEY_MANAGEMENT.md` §12.6.

## References

`docs/plans/KEY_MANAGEMENT.md`; `docs/FIRMWARE_REQUIREMENTS.md` §2.4, §4;
`pqfoundry/docs/architecture.md`; `pqcore/docs/planning/LMS_XMSS.md` §3.6, §8.9.
