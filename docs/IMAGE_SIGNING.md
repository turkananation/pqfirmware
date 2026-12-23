# Signed boot images: production and verification

Status: host simulation and QEMU bring-up only. No hardware has been tested
and no FIPS 140-3, CC or EUCC claim is made. The keys described here are test
keys unless explicitly stated otherwise.

Sources: `include/pqfw/boot/image_header.hpp`,
`include/pqfw/boot/image_verifier.hpp`,
`include/pqfw/boot/pqcore_providers.hpp`,
`src/boot/image_header.cpp`, `src/boot/image_verifier.cpp`,
`src/boot/signed_image.cpp`, `src/boot/pqcore_providers.cpp`,
`rust/pqcore_boot_vector_gen/src/main.rs`,
`bsp/qemu_riscv32/signed_test_image.hpp`,
`bsp/qemu_riscv32/signed_test_image_lms.hpp`,
`bsp/qemu_riscv32/lms_test_signer.*`, `rust/pqcore_rv32_shim/src/lib.rs`.

---

## 1. Image layout

An image is:

```text
+--------------------------+ 0x00
| 256-byte signed header   |
+--------------------------+ 0x100
| payload (image_size B)   |
+--------------------------+ 0x100 + image_size
| detached signature       |  (only when the header carries a SIG1 descriptor)
+--------------------------+
```

All 32-bit integers in the header are big-endian.

### Header fields (`ImageHeader`)

| Offset | Field | Meaning |
| ---: | --- | --- |
| 0x00 | `magic` | `0x50514657` ("PQFW") |
| 0x04 | `version` | Header version; currently 1 |
| 0x08 | `svn` | Image security version number (anti-rollback counter) |
| 0x0C | `target_sku_mask` | Target SKU mask |
| 0x10 | `image_size` | Payload bytes after the header |
| 0x14 | `sig_algo` | Signature algorithm id |
| 0x18 | `image_hash` | 32-byte SHA3-256 of the payload |
| 0x38 | `header_crc32c` | CRC-32C over bytes 0x00..0x37 |
| 0x3C | `signature[196]` | Inline signature or a `SIG1` descriptor |

`static_assert`s pin every offset and the total size to 256 bytes
(`image_header.hpp`).

### Signature field

The 196-byte field holds either:

- an inline signature, or
- a 36-byte descriptor (`SignatureDescriptor`):

| Offset in field | Field |
| ---: | --- |
| 0x00 | magic `0x53494731` ("SIG1") |
| 0x04 | algorithm (must equal `sig_algo`) |
| 0x08 | signature offset, from the start of the image |
| 0x0C | signature length |
| 0x10 | reserved[5], must be zero |

The descriptor exists because every currently supported signature is larger
than 196 bytes: ML-DSA-65 is 3309, ML-DSA-87 is 4627, LMS h=10 is 1452 and the
two-level HSS vector carries 2644 signature bytes. In practice the descriptor
form is always used; the inline form remains part of the format.

### Algorithm ids

| Value | `SignatureAlgorithm` |
| ---: | --- |
| 1 | `kMlDsa65` |
| 2 | `kMlDsa87` |
| 3 | `kLms` (single-level LMS, RFC 8554) |
| 4 | `kHss` (multi-level HSS, RFC 8554) |

Unknown ids are rejected as `kUnsupported` by
`validate_image_header`.

---

## 2. What is signed

The signed message is **the header prefix (bytes 0x00..0x37) plus the
payload**. The prefix is everything before the CRC field: magic, version, SVN,
SKU, image size, algorithm, payload hash.

- `ML-DSA-65` / `ML-DSA-87`: the prefix is passed as the `context` parameter
  and the payload as `message` (`PqcoreSignatureVerifier::verify`).
- `LMS` / `HSS`: the algorithm has no context parameter, so the verifier stages
  `prefix || payload` into a bounded buffer
  (`kHeaderCrcOffset + kMaxBootPayloadBytes`) and verifies that concatenation
  as one message (`verify_lms`). The payload is bounded by
  `kMaxBootPayloadBytes = 4096` (`include/pqfw/config.hpp`).
- The CRC field (0x38) and the signature field (0x3C) are **not** signed. The
  CRC is corruption detection, not authenticity; the payload hash inside the
  prefix ties the signed prefix to the payload.

The HSS public key's level count is parsed and required to be 1..8 before
verification when the engine exposes `pqcore_hss_public_key_levels`.

---

## 3. Verification flow

`ImageVerifier::verify(image, expected_sku_mask)` in
`src/boot/image_verifier.cpp`:

1. Require at least 256 bytes (`kInvalidLength`).
2. Parse the header: length and magic (`parse_image_header`).
3. Validate policy (`validate_image_header`):
   - magic, header version, known signature algorithm,
   - non-zero image size within `kMaxBootPayloadBytes`,
   - SKU mask compatibility (`kPolicyDenied`),
   - header CRC-32C (`kCrcMismatch`).
4. Require `image_size <= image.size() - 256`, then take the payload subspan.
5. Determine the signature:
   - If the image has exactly `256 + image_size` bytes, the signature is the
     inline 196-byte field.
   - Otherwise the field must parse as a descriptor whose algorithm equals
     `sig_algo`, whose offset equals `256 + image_size` and whose length is
     non-zero; the image must end exactly after that signature. Trailing bytes
     without a descriptor are `kInvalidLength`.
6. Hash the payload with the injected `IHashProvider` and compare with
   `image_hash` using `ct_equal_bytes` (direct and complemented comparison).
   Mismatch is `kIntegrityFailed`.
7. Verify the signature over prefix + payload with the injected
   `ISignatureVerifier`.
8. Return `VerifiedImage{svn, image_size, algorithm}`.

One-call policy helper: `boot::verify_signed_image(api, module, image,
public_key, expected_sku_mask)` (`src/boot/signed_image.cpp`) binds
`PqcoreHashProvider` and `PqcoreSignatureVerifier` to an engine table and runs
the same verifier. The app exposes it to BSPs as
`pqfw_app_verify_image` (`src/app/main_loop.cpp`).

---

## 4. Supported algorithms per build

| Build | ML-DSA-65 | ML-DSA-87 | LMS | HSS | Notes |
| --- | --- | --- | --- | --- | --- |
| Host tests with real PQCore (`test-pqcore`) | yes | yes | yes | yes | Full C ABI |
| Host tests without PQCore | no | no | no | no | Stub verifier returns `kUnsupported` |
| Host freestanding ELF | no | no | no | no | Null engine table, fails closed |
| qemu RV32 (shim) | yes | no | yes | yes | `rust/pqcore_rv32_shim`: SHA3-256, ML-DSA-65 verify, LMS/HSS verify, HSS levels |
| qemu RV64 / Cortex-M3 / user-mode | no | no | no | no | No engine bound |

The RV32 shim is a bring-up binding: it implements no lifecycle or self-tests,
so its service indicator is always non-approved. The firmware records the
indicator and never overrides it.

---

## 5. Key handling

- **Verification keys are inputs.** `verify_signed_image` takes a
  `ConstByteSpan public_key` from the caller. The firmware has no built-in
  trust anchor. The BSP owns the key (for example the `inline constexpr`
  arrays in `bsp/qemu_riscv32/signed_test_image*.hpp`), and the app owns the
  policy that calls it.
- **The verifier borrows the key.** `PqcoreSignatureVerifier` holds a
  `ConstByteSpan` for its lifetime; the key bytes must outlive it.
- **Lengths are checked.** ML-DSA-65 requires exactly 1952 public-key bytes and
  ML-DSA-87 exactly 2592 (`kInvalidLength` otherwise). HSS levels are validated
  as above.
- **No private signing key is in the firmware image.** The image verifier only
  verifies. The attestation quote signer is injected separately
  (`ISignatureSigner` / `QuoteSignerHooks`), and the RV32 bring-up signer is
  explicitly public test data with a fixed leaf (`bsp/qemu_riscv32/lms_test_signer.hpp`).
- **Provisioning is planned, not implemented.** The design has an OTP/PUF root
  wrapping the firmware verification key (`docs/FIRMWARE_REQUIREMENTS.md`
  section 4); `FR-KEY-05` is marked "planned".
- **Service indicator.** pqcore's one-byte `indicator` is stored
  (`last_indicator`) and converted in one place
  (`fips::ServiceIndicator::from_pqcore_indicator`; 0 = approved in pqcore,
  bit 0 = 1 = approved in firmware).

---

## 6. How a signed image is produced

There is no general-purpose image signer in the repository. Two paths exist:

1. **LMS/HSS generator (in-tree, reproducible):**
   `rust/pqcore_boot_vector_gen` is a host-only Rust binary. It:
   - builds a throwaway LMS key (`h=10`, LM-OTS w=8, SHA-256) and a two-level
     HSS key (`h=5` per level) from hard-coded test ids and seeds;
   - builds a 64-byte deterministic payload
     (`byte[i] = (i * 7 + 3) & 0xFF`);
   - assembles a header prefix exactly as `ImageHeader` does (SVN 3, SKU 1,
     SHA3-256 payload hash);
   - signs `prefix || payload` with each key;
   - emits a C++ header with the public keys, the signed images and the SVN/SKU
     constants.

   It is never linked into firmware and its seeds never appear in the output.

2. **ML-DSA vector (generated once, not reproducible):**
   `bsp/qemu_riscv32/signed_test_image.hpp` was produced once on the host with
   a real PQCore ML-DSA-65 engine. ML-DSA signing is hedged, so the exact
   signature cannot be regenerated; the file's comment says any valid
   signature over the same image verifies.

To regenerate the LMS/HSS header:

```sh
cd rust/pqcore_boot_vector_gen
cargo run --release > ../../bsp/qemu_riscv32/signed_test_image_lms.hpp
```

The crate depends on `../../../pqcore` path crates, so a `pqcore` sibling
checkout is required (`docs/SETUP.md` section 4).

---

## 7. Test vectors

| Vector | File | Size | SVN/SKU | Signature |
| --- | --- | ---: | --- | --- |
| ML-DSA-65 image + 1952-byte key | `bsp/qemu_riscv32/signed_test_image.hpp` | image 3629 B | 3 / 1 | ML-DSA-65 (3309 B detached) |
| LMS h=10 image + 56-byte key | `bsp/qemu_riscv32/signed_test_image_lms.hpp` | image 1772 B | 3 / 1 | LMS (1452 B detached) |
| HSS 2 x h=5 image + 60-byte key | same | image 2964 B | 3 / 1 | HSS (2644 B detached) |

Sizes are consistent with `256 + 64 + signature`. SVN and SKU are declared as
`inline constexpr` beside each array.

Tests that use them:

- `tests/unit/test_boot.cpp` - header round-trip and rejections, verifier
  paths with fake hash/signature providers.
- `tests/unit/test_pqcore_binding.cpp` - real PQCore C ABI: build an image,
  sign it, verify it, reject corruption.
- `tests/unit/test_rv32_secure_boot.cpp` - re-verifies the ML-DSA-65, LMS and
  HSS vectors with the host engine; a null table and a hash-only table fail
  closed; tampered payload, bad signature and mismatched descriptor algorithm
  are rejected.
- `bsp/qemu_riscv32/boot.cpp` - on target: verify ML-DSA-65, LMS and HSS;
  reject a tampered payload, a bad LMS signature and a null engine; then serve
  a framed UART quote signed with the test LMS key and verified on target.

Recorded results are in `docs/BOOT_AND_SIMULATION.md` and
`docs/POST_BOOT_IMPLEMENTATION.md`.

---

## 8. Points that are inconsistent or not specified in the source

- `include/pqfw/boot/image_verifier.hpp` still comments that the pqcore-backed
  hash uses SHA-256 "because pqcore ABI 1 exposes no SHA3-256 entry point".
  The implemented `PqcoreHashProvider::hash32` calls
  `pqcore_module_sha3_256`, and `docs/ARCHITECTURE.md` says the image hash is
  SHA3-256. The comment is stale; the code and the docs agree on SHA3-256.
- The format's maximum payload is the compile-time `kMaxBootPayloadBytes`
  (4096) - larger images need a streaming hash design that does not exist.
- The inline-signature path is not exercised by any current vector because all
  supported signatures exceed 196 bytes.
- The trust anchor for production keys is not specified in code; it is a
  design item (`FR-KEY-05`, planned).
- No signing-key ceremony, storage or HSM procedure is specified in this
  repository.
