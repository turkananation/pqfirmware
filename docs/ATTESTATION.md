# Measured-boot attestation quote

Status: draft. Host simulation and QEMU bring-up only. This describes the
quote implemented in this repository; it is not a remote-attestation standard,
not a certificate format, and not a security certification.

Sources: `include/pqfw/boot/attestation.hpp`,
`src/boot/attestation.cpp`, `include/pqfw/app/attestation_service.hpp`,
`src/app/attestation_service.cpp`, `include/pqfw/boot/measured_boot.hpp`,
`src/boot/measured_boot.cpp`, `include/pqfw/boot/image_header.hpp`,
`tests/unit/test_attestation.cpp`, `tests/unit/test_transport.cpp`.

## 1. Overview

A quote binds the sealed measurement log to a caller-supplied nonce, an image
SVN and a signature algorithm, and then signs it. The firmware builds the
quote; the challenger verifies it. The firmware never handles the signer's
secret key: signing is injected through `ISignatureSigner`
(`attestation.hpp`), and verification is injected through a callback
(`QuoteVerifyFn`) so a consumer can bind the platform verifier.

The transport command is `0x0003` (`kCommandAttestQuote`) and is served by
`AttestationService` (`attestation_service.hpp`).

```text
MeasurementLog (sealed, non-empty)
        |
        v
build_quote_body  ->  80-byte QuoteBody  ->  signer.sign(body)  ->  body || signature
        ^                                                              |
   nonce, svn, algorithm                                           verifier callback
```

## 2. Quote body layout

The canonical signed message is exactly the 80-byte body, big-endian:

| Offset | Size | Field | Source |
| ---: | ---: | --- | --- |
| 0 | 4 | version = 1 | `kQuoteVersion` |
| 4 | 4 | image SVN | `SessionConfig::image_svn` / `bind(..., svn)` |
| 8 | 4 | measurement stage count | `MeasurementLog::count()` |
| 12 | 4 | signature algorithm id | `ISignatureSigner::algorithm()` |
| 16 | 32 | nonce | the request body, exactly 32 bytes |
| 48 | 32 | measurement digest | `MeasurementLog::final_digest()` |

Constants (`attestation.hpp`):

| Constant | Value |
| --- | ---: |
| `kQuoteVersion` | 1 |
| `kQuoteNonceBytes` | 32 |
| `kQuoteBodyBytes` | 80 (`4*4 + 32 + 32`) |
| `kMaxQuoteSignatureBytes` | 4096 (upper bound for any supported signature) |
| `kMaxQuoteBytes` | 4176 (`80 + 4096`) |

`static_assert(kQuoteBodyBytes == 80U)` guards the layout. There is no field
for a timestamp, a device identity, a firmware version or a log transcript.

Signature algorithm ids (`SignatureAlgorithm` in `image_header.hpp`):

| Value | Name |
| ---: | --- |
| 1 | `kMlDsa65` |
| 2 | `kMlDsa87` |
| 3 | `kLms` |
| 4 | `kHss` |

The quote does not restrict the id to this set when decoding; the verifier
callback receives whatever the body declares and decides what it supports.

## 3. Measurement digest

The digest is not the hash of the firmware bytes directly. The log is designed
so that each boot stage extends a `MeasurementLog` with the digest of the
code/data it is about to execute (stage number, length, 32-byte digest). Rules
from `measured_boot.hpp` / `measured_boot.cpp`:

- at most `kMaxStages` entries (`kMaxMeasurements` = 8);
- stage numbers must strictly increase (`stage <= previous` is
  `kInvalidArgument`);
- extending a sealed log is `kInvalidState`;
- `final_digest` concatenates the per-stage 32-byte digests in order and hashes
  the result once with the bound `IHashProvider`
  (`H(d1 || d2 || ... || dn)`);
- the log is sealed before handoff so a later stage cannot rewrite it.

In the UART bring-up the measured image is hashed as stage 1 and the log is
then sealed. `MeasurementLog` supports up to 8 strictly increasing stages, but
in this tree the only producer is `CommandSession::initialize`; the boot chain
does not extend the log (no other call site exists in `src/` or `bsp/`).

## 4. Signature framing

The signed quote is:

```text
+----------------------+--------------------------------+
| 80-byte body         | signature                      |
+----------------------+--------------------------------+
  offset 0               offset 80
```

- There is no length prefix, no algorithm wrapper and no signature field inside
  the body: the frame's payload length delimits the signature.
- `sign_quote` requires `out.size() >= kQuoteBodyBytes`, builds the body,
  encodes it, then hands `out.subspan(80, out.size()-80)` to the signer. The
  returned length is `80 + signature_length`.
- If the signer reports a length larger than the signature area, the result is
  `kInternal`.
- The signature covers exactly the 80 body bytes, not the transport frame
  header or CRC.
- Signature sizes seen in the tree: the test fake signer writes 8 bytes; the
  LMS test signer writes 1292 bytes
  (`bsp/qemu_riscv32/lms_test_signer.hpp`, `kLmsTestSignatureBytes`); ML-DSA-65
  is 3309 bytes (`pqcore_ffi.hpp`, `kPqcoreMldsa65SignatureBytes`).
- Over the UART session the response payload area is 4096 bytes, so the
  signature area is at most 4016 bytes.

## 5. Service rules (`AttestationService`)

`bind(log, signer, hash, svn)` may be called once; a second call is
`kInvalidState`. `handle(request, response)` enforces:

| Order | Check | Failure |
| ---: | --- | --- |
| 1 | bound, signer non-null, hash non-null | `kNotInitialized` |
| 2 | no quote yet this boot | `kBusy` |
| 3 | request is exactly 32 bytes | `kInvalidLength` |
| 4 | log sealed and non-empty | `kInvalidState` |
| 5 | sign succeeds | the signer's error |

On success it sets the one-quote latch and returns the quote length.

`FunctionSigner` is an `ISignatureSigner` over `QuoteSignerHooks`
(`{algorithm, sign, context}`). If the sign hook is null, `sign` returns
`kNotInitialized`; nothing is fabricated. In `pqfw_app_transport_init` the
bridge reports `kAuthenticationFailed` when the BSP hook returns a negative
value, and `kInternal` when the BSP hook reports more bytes than the buffer.

## 6. Verifier rules

`verify_quote(quote, expected_svn, expected_nonce, verify, context)` performs,
in order:

| Order | Check | Failure |
| ---: | --- | --- |
| 1 | `verify` callback is non-null | `kNotInitialized` |
| 2 | `quote.size() > 80` (at least one signature byte) | `kInvalidLength` |
| 3 | body decodes; version must be 1 | decode error (`kUnsupported` for a version other than 1) |
| 4 | `body.svn == expected_svn` | `kRollback` |
| 5 | `body.stage_count != 0` | `kInvalidState` |
| 6 | `expected_nonce.size() == 32` | `kInvalidLength` |
| 7 | nonce equals expected, constant-time (`ct_equal_bytes`) | `kReplay` |
| 8 | callback verifies the signature over the 80 body bytes | the callback's error |

Important consequences of this exact code:

- **SVN is compared for equality, not ordering.** A quote with a newer SVN than
  expected also fails with `kRollback`. The expected SVN must come from a
  trusted source (for example the device's anti-rollback state).
- **The measurement digest is not recomputed or compared** by the verifier; it
  is authenticated only through the signature. A verifier that wants to check
  specific firmware must inspect the digest (or the log) itself. What a
  verifier should compare the digest against is not specified in the source.
- **The nonce is the only freshness value.** There is no timestamp or counter
  in the quote, so a challenger that reuses a nonce, or skips the nonce check,
  gets no replay protection.
- **The algorithm id is passed to the callback**, which must decide whether it
  is acceptable. `verify_quote` itself does not check it.
- **No signature is parsed here.** Any structure inside the signature is the
  callback's business.
- Verification does not check the OTP floor or any anti-rollback state; that
  is the caller's job (`docs/AB_UPDATE.md`).

## 7. Worked example

A hypothetical two-stage example (the format allows it; the UART bring-up
produces one stage) with nonce `00 01 ... 1F`, SVN 7 and an LMS signer:

```text
body (before the digest):
00 00 00 01    version = 1
00 00 00 07    SVN
00 00 00 02    stage count = 2
00 00 00 03    algorithm = LMS
00 01 02 ... 1F  nonce
<32 bytes>     measurement = H(d1 || d2)
```

The complete quote is those 80 bytes followed by the 1292-byte LMS signature
for a total of 1372 bytes. Verification with `expected_svn = 7` and the same
nonce reaches the callback; with `expected_svn = 6` it returns `kRollback`
before any signature check; with a nonce whose first byte is flipped it
returns `kReplay`. These are the cases exercised in
`tests/unit/test_attestation.cpp`.

## 8. Error codes

| Error | Meaning in this subsystem |
| --- | --- |
| `kInvalidState` | service already bound; log not sealed; log empty; stage count zero at verify |
| `kNotInitialized` | service or signer not bound; null verifier callback |
| `kBusy` | a quote was already produced this boot |
| `kInvalidLength` | nonce not exactly 32 bytes; quote not longer than the body; output smaller than the body |
| `kRollback` | quote SVN differs from the expected SVN |
| `kReplay` | quote nonce differs from the expected nonce |
| `kUnsupported` | quote body version is not 1 |
| `kAuthenticationFailed` | signer or verifier rejected the signature (BSP bridge or callback) |
| `kInternal` | signer reported a length beyond the signature area |

## 9. Security rules

- A quote is only produced from a sealed, non-empty log, so the measurement
  cannot change after signing.
- The nonce is supplied by the challenger, never generated by the firmware.
- The nonce comparison is constant-time and checks both direct and complemented
  accumulators (`ct_equal_bytes`).
- One quote per boot limits stateful-signature leaf reuse in this bring-up.
- The signer owns its key; no key material appears in this module.
- The verifier fails closed on a null callback and never skips the signature
  check.

## 10. Non-claims

- This is not a standard attestation format (no EAT, no TPM quote, no
  certificate chain) and nothing here is interoperable with one.
- The quote proves only: a holder of the signing key signed this body. It does
  not by itself prove that the firmware is genuine, unmodified or fresh; those
  properties depend on what the verifier does with the measurement digest, the
  expected SVN and the nonce.
- The measurement digest is only as trustworthy as the `IHashProvider` and
  the stages that extended the log; there is no hardware root of trust in this
  path.
- The RV32 UART bring-up signs with a test LMS key, and the transport unit test
  uses a deterministic fake signer. Neither is cryptography evidence.
- No key provisioning, key storage or attestation-key hierarchy is
  implemented here (`docs/KEY_HIERARCHY.md`).
- No hardware has been tested; no FIPS 140-3, CC, EUCC or MISRA compliance is
  claimed.
