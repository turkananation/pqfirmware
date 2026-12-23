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
| 6 | Provision a production root (PUF/OTP, wrapped keys) and reissue trust anchors | pqfirmware + pqfoundry | Secure-element part, PUF characterization | **Software path done** (models + tests); hardware path blocked |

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

### Software path (done, host simulation)

| File | Purpose |
| --- | --- |
| `include/pqfw/hal/i_puf.hpp`, `bsp/sim_host/sim_puf.hpp/.cpp` | PUF contract and the SRAM-startup model (`PufSim`): per-instance entropy, configurable error rate, repetition-code helper data, reconstruction threshold, R retries and the B-boot one-way fallback latch |
| `include/pqfw/hal/i_secure_element.hpp`, `bsp/sim_host/sim_secure_element.hpp/.cpp` | SE contract and model (`SecureElementSim`): per-domain monotonic counters, mutual HMAC challenge-response, domain selector, persistent counter store, rollback/floor/auth latches |
| `include/pqfw/boot/otp_map.hpp`, `src/boot/otp_map.cpp` | `OtpMap`: the single OTP layout (512 B root/helper, 8 x 64 B domain floors, 1024 B reserved pool), claim/enable/read/write, one-way semantics |
| `include/pqfw/crypto/hkdf.hpp`, `src/crypto/hkdf.cpp` | HKDF-SHA-256 over an injected HMAC and the central label registry |
| `include/pqfw/boot/provisioning.hpp`, `src/boot/provisioning.cpp` | The resumable provisioning flow and `check_domain_binding` |
| `bsp/common/mmio_otp.hpp/.cpp` | `hal::IOtp` over an MMIO window (host-tested over `SimMmio`) |
| `tests/unit/test_provisioning.cpp` | Happy path, power loss at every step, PUF threshold/fallback, SE tamper matrix, domain isolation, OTP one-way, zeroization, public-only export |

Command and observed result:

```sh
make -f Makefile.pqfw test
# pqfw layered host tests: 4638 checks, 0 failures
# RESULT: PASS
```

The happy path derives the root, KEK, journal MAC key and attestation key,
stores the two secrets in the vault, exports only a public digest, burns the
provisioning-complete flag and advances the lifecycle to Provisioned. A power
loss before each of the eight steps resumes to a complete state on the next
run; a corrupt or complete store is refused. De-provisioning returns
`kPolicyDenied` (OTP is one-way).

Honest limits: the PUF, SE, OTP and vault are functional models; the
HKDF/HMAC and hash are injected, and the host tests use deterministic stand-ins
that are explicitly not cryptography. The attestation "public key" is a digest
of a derived seed, not a real certificate chain. The secure element is not
connected. There is no hardware, FIPS, CC, EUCC or MISRA claim.

### Hardware path (blocked)

- PUF characterization and pass criteria, the PQFoundry OTP provisioning
  ceremony, secure-element procurement, the provisioning ceremony, HSS trust
  anchor reissue after item 1, and the silicon re-verification list are
  documented in `docs/HIL_PLAN.md` section 4.4.
- Blockers: no secure-element part is selected, no PUF is characterized, and
  PQCore's HSS P0 remediation (item 1) is still in progress.
- The RV32 qemu image has no OTP, PUF or secure-element device, so the
  software path runs on the host only; `MmioOtp` is the register-level adapter
  a real SoC would expose.

## Rules

- Never weaken a check to make a platform pass.
- Every item records the exact command and observed evidence.
- Blocked items are reported as blocked with the blocker, never as done.
- No FIPS, CC, EUCC or MISRA claim is made here.
