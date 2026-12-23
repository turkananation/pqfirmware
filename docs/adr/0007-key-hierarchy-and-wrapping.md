# ADR 0007: Key hierarchy and wrapping

## Status

Proposed. `KeySlotTable`, the key-vault registers, the zeroize controller and
the tamper wiring exist in host simulation; the KEK, PUF root and wrapping do
not. No hardware has been tested; no FIPS, CC, EUCC or MISRA compliance is
claimed.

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
  (`register_schema.toml:265-295`); host model 4 slots × 32 B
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

What does not exist: a KEK, a KDF, key wrapping, a PUF driver in firmware
(no `hal::IPuf`), and any OTP map that assigns key material a home.

## Decision

1. **Hierarchy:** OTP/PUF root → KEK → purpose-bound child keys, as in
   `docs/plans/KEY_MANAGEMENT.md` §2.
2. **The KEK never leaves the vault** and wraps only lower-rank keys.
3. **Handles, not pointers:** callers receive a generation-checked `u32`
   handle; key bytes are only ever inside the vault/CSP region.
4. **Wrapped blobs are purpose-, algorithm- and generation-bound** by a header
   (`KEY_MANAGEMENT.md` §6). A blob used outside its purpose is rejected.
5. **No unwrap-to-caller-buffer API.** Unwrapping loads a vault slot.
6. **Zeroize on tamper/reset:** slot retirement happens only after the RAM
   zeroize walk verifies, then a zeroize reset is requested
   (`security_monitor.hpp:4-15`).
7. **Public keys and digests only** may leave the CSP region; the firmware
   verification key's integrity is anchored by an OTP digest.
8. **Provisioning by PQFoundry:** PUF helper, initial index, public material
   and ceremony audit are written by the ATE; private seeds and the KEK are
   never seen by it (`pqfoundry/docs/architecture.md:44-67`).

## Consequences

Positive:

- A compromise of one child key does not expose the root or the other
  children, and a stolen NVM image contains no key material.
- Purpose binding prevents cross-protocol key reuse (for example using the
  attestation key as a journal MAC key).
- The model maps directly onto a hardware vault: the table and handles stay in
  firmware, the bytes move into hardware.

Negative:

- Availability: with no key export (SP 800-208 §8.1 restriction,
  `LMS_XMSS.md:53-56`), a lost device means lost signing capability.
- Many keys share one 16 KiB CSP region and an 8-slot table; slot exhaustion
  is a hard failure, not a fallback.
- The VAULT geometry mismatch (8 handles vs 4 × 32 B) must be fixed before
  binding real keys.
- A KDF and wrapping construction must be chosen and analyzed; none is
  specified in the source.

## Alternatives considered and rejected

1. **Flat key store at fixed addresses.** Rejected: no purpose binding, no
   generation, and a stray pointer can read any key.
2. **MAC-only keys (integrity without confidentiality).** Rejected: the
   journal MAC key and the seeds would be readable from storage; the
   requirement forbids key material in NVM (`FIRMWARE_REQUIREMENTS.md:262-263`).
3. **Exportable seeds with a backup file.** Rejected: SP 800-208 restricts
   private-key export (`LMS_XMSS.md:53-56`), and an export path defeats the
   non-exportable root.
4. **Software-only keys in RAM.** Rejected: lost on reset and outside the CSP
   region rule (FR-KEY-01).
5. **PUF-only root with no OTP.** Rejected: PUF helper data and lifecycle still
   need one-way storage, and a PUF alone is not characterized (no stability or
   aging evidence, `puf.rs:1-5`).
6. **OTP-only root with no PUF.** Not rejected, but deferred: OTP is one-way and
   cannot be rotated; the decision between the two is open
   (`FIRMWARE_REQUIREMENTS.md:319-327` item 5).

## References

`docs/plans/KEY_MANAGEMENT.md`; `docs/FIRMWARE_REQUIREMENTS.md` §2.4, §4;
`pqfoundry/docs/architecture.md`; `pqcore/docs/planning/LMS_XMSS.md` §3.6.
