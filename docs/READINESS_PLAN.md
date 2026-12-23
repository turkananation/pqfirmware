# Firmware readiness plan (ordered)

Status: plan, 2026-12-23. Host simulation only; no hardware claim.

This is the ordered list of what must fully happen before the firmware can be
called ready. Each item records its owner repository, its prerequisite, the
concrete work, and the acceptance evidence. The firmware agent works the
unblocked items; the rest are explicitly blocked, not silently skipped.

| # | Item | Owner | Prerequisite | State |
| --- | --- | --- | --- | --- |
| 1 | Close the HSS P0 key reuse before any stateful signing ships | pqcore (`pqcore-lms`) | PQCore remediation agent | In remediation |
| 2 | Finish RV32 ML-DSA binding and record the whole-boot stack; keep LMS/HSS fallback | pqfirmware | PQCore verify at 46,228 B | **Done**: `secure boot: PASS (ML-DSA-65)`, whole boot 46,516 / 65,536 B |
| 3 | Expose key generation and signing in the firmware service layer | pqfirmware + pqcore FFI | none (PQCore has the operations) | Next |
| 4 | Build the first accelerator datapath (Keccak, then NTT) and prove firmware <-> RTL co-simulation in Verilator | pqcore RTL + pqfirmware | PQCore remediation agent releases the tree | Blocked |
| 5 | Make SIMD selection explicit on host targets and measure it; document RV32 as scalar | pqfirmware + pqcore features | none | Next |
| 6 | Provision a production root (PUF/OTP, wrapped keys) and reissue trust anchors | pqfirmware + pqfoundry | Secure-element part, PUF characterization | Partially blocked |

## 1. HSS P0 (blocking, pqcore)

- Confirmed by probe: one LM-OTS key signed two digests through the public
  signer; the child tree is identical across parent leaves.
- Approved fix: cache the parent signature in the expanded v1 journal record
  and derive each child tree from `(parent seed, parent I, parent leaf)`.
- Firmware rule until it lands: no stateful signing service is enabled, and
  the firmware must not expose HSS signing.

## 2. RV32 ML-DSA (done)

- Evidence: `make -f Makefile.pqfw run-firmware-riscv32` prints
  `secure boot: PASS (ML-DSA-65)`, the tampered-image check is rejected and
  the whole-boot stack high-water is `0xB5B4` = 46,516 of 65,536 bytes.
- Keep LMS/HSS as alternative signature algorithms in the image header.

## 3. Key generation and signing service

- Route `pqcore_mldsa65/87_keygen`, `pqcore_mldsa65/87_sign`,
  `pqcore_mlkem768_keygen/encaps/decaps` through the firmware crypto service
  and the command protocol instead of `kUnsupported`.
- Every generated key is bound to a typed key-slot handle; no raw pointer
  escapes.
- Entropy is declared through the module; failures latch.
- Zeroize on release, error and reset; add negative tests (bad lengths, wrong
  slot, tampered ciphertext/signature, entropy failure).
- Acceptance: an end-to-end command session generates a key, signs, verifies
  and exports only public data, with the secret never leaving the CSP region.

## 4. Accelerator datapath and co-simulation

- RTL: Keccak-f[1600] core first, then an ML-KEM NTT, behind the existing CSR
  window and schema.
- Firmware: bind the accelerator HAL to the PQCore kernel traits, then to the
  Verilator model over `IMmio`.
- Acceptance: Verilator co-simulation trace matches the software kernel
  bit-for-bit for the covered operations, and the trace is verified by the
  PQVerify trace contract.

## 5. SIMD selection on host targets

- Select a SIMD backend explicitly (feature/target) in the firmware host build
  and prove it with a counting-kernel test or Callgrind.
- Document that RV32IMAC has no vector extension and runs scalar only.

Evidence: `include/pqfw/core/simd.hpp` selects AVX2/SSE2/NEON/scalar from the
target feature macros at compile time, and `tests/unit/test_simd.cpp` proves the
host x86-64 build selects SSE2 or AVX2 by checking the counting kernel's
`vector_ops > 0` (with the scalar remainder still covering every word).
RV32IMAC compiles the scalar path: no vector extension exists.
`make -f Makefile.pqfw test` -> 4459 checks, 0 failures.

## 6. Production root and trust anchors

- Root from PUF with OTP helper data (fallback to OTP), KEK via HKDF-SHA-256,
  wrapped keys in the schema-generated 8-slot vault.
- Retire and reissue every multi-level HSS trust anchor after item 1.
- Provisioning is owned by PQFoundry; the secure-element part and PUF
  characterization are hardware prerequisites.

## Rules

- Never weaken a check to make a platform pass.
- Every item records the exact command and observed evidence.
- Blocked items are reported as blocked with the blocker, never as done.
- No FIPS, CC, EUCC or MISRA claim is made here.
