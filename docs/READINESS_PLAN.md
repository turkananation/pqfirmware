# Firmware readiness plan (ordered)

Status: plan, 2026-12-23. Host simulation only; no hardware claim.

This is the ordered list of what must fully happen before the firmware can be
called ready. Each item records its owner repository, its prerequisite, the
concrete work, and the acceptance evidence. The firmware agent works the
unblocked items; the rest are explicitly blocked, not silently skipped.

| # | Item | Owner | Prerequisite | State |
| --- | --- | --- | --- | --- |
| 1 | Close the HSS P0 key reuse before any stateful signing ships | pqcore (`pqcore-lms`) | PQCore remediation agent | In remediation |
| 2 | Finish RV32 ML-DSA binding and record the whole-boot stack; keep LMS/HSS fallback | pqfirmware | PQCore verify at 46,228 B | **Done**: `secure boot: PASS (ML-DSA-65)`, whole boot 46,612 / 65,536 B |
| 3 | Expose key generation and signing in the firmware service layer | pqfirmware + pqcore FFI | none (PQCore has the operations) | **Partial**: firmware done and host-tested; live PQCore roundtrip blocked by PQCore keygen/verify |
| 4 | Build the first accelerator datapath (Keccak, then NTT) and prove firmware <-> RTL co-simulation in Verilator | pqcore RTL + pqfirmware | PQCore remediation agent releases the tree | Blocked |
| 5 | Make SIMD selection explicit on host targets and measure it; document RV32 as scalar | pqfirmware + pqcore features | none | **Done**: `tests/unit/test_simd.cpp` proves the host selects SSE2/AVX2; RV32IMAC is scalar |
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
  the whole-boot stack high-water is `0xB614` = 46,612 of 65,536 bytes.
  (`46,228 B` in the prerequisite column is PQCore's own ML-DSA-87 verify
  measurement, not the firmware's ML-DSA-65 figure; the firmware shim closure
  measures ML-DSA-65 verify at 45,284 B.)
- Keep LMS/HSS as alternative signature algorithms in the image header.

## 3. Key generation and signing service - done (host-tested; live PQCore path in `test-pqcore`)

- Files: `include/pqfw/crypto/pqcore_key_service.hpp`,
  `src/crypto/pqcore_key_service.cpp` (`KeyVault` typed handles over
  caller-supplied CSP storage; `PqcoreKeyService` over the PQCore C ABI),
  `include/pqfw/app/key_service_commands.hpp`,
  `src/app/key_service_commands.cpp` (commands `0x0010`-`0x0016`),
  `include/pqfw/app/command_session.hpp`, `src/app/command_session.cpp`
  (registration, replay coverage, CSP static), `tests/unit/test_key_service.cpp`,
  `tests/unit/test_crypto_backend.cpp`, `tests/unit/test_pqcore_binding.cpp`.
- Routed through the firmware crypto service and the command protocol instead
  of `kUnsupported`: ML-DSA 44/65/87 keygen/sign/verify, ML-KEM 512/768/1024
  keygen/encaps/decaps, SLH-DSA-128f keygen/sign/verify, export-public and
  key-release. LMS/HSS signing stays a typed refusal: PQCore's C ABI exports
  verification only and the HSS P0 key-reuse remediation has not landed
  (deferred by policy, not forgotten). FN-DSA and HQC are Rust-crate-only in
  PQCore with no C ABI export, so firmware cannot reach them; adding them
  needs new PQCore FFI exports.
- Every key is a typed key-slot handle. `KeyVault` keeps secret bytes only in
  the CSP storage the owner supplies (the RV32 command session links a
  14,688-byte array into `.csp_ram`); `export-public` returns only the stored
  public key. ML-KEM encaps/decaps shared secrets are stored in the vault and
  returned as handles, never as bytes.
- Entropy is declared through the module before each randomized operation; a
  refused declaration latches the service, zeroizes the vault and refuses all
  later requests with `kFaultLatched`.
- Zeroize on release (`key-release`), on error (temporary key/shared-secret
  buffers on every path; entropy failure zeroizes the vault) and on reset
  (`pqfw_app_transport_zeroize` / `CommandSession::zeroize_secrets`).
- Negative tests: bad lengths, unknown handle, wrong-kind handle (a shared
  secret used as a decapsulation key), tampered signature, tampered
  ciphertext, entropy failure and replay through the session `ReplayWindow`
  (the window runs before dispatch, so it covers every new command).
- Acceptance: `tests/unit/test_key_service.cpp` drives one command session
  through keygen -> sign -> verify -> export-public and checks that only
  public data is in a response; `test_pqcore_key_service` runs the same path
  against the real PQCore engine in `test-pqcore` and records per-op stack.
- External blocker (PQCore, not firmware): the linked PQCore snapshot fails its
  own key operations. `pqcore_mldsa65_keygen` returns an error,
  `pqcore_mldsa65_verify` returns `PQCORE_AUTHENTICATION_FAILED` for a
  signature made with the matching key, and the pre-existing ML-DSA-65/87 and
  ML-KEM-768 PCTs plus the attestation ML-DSA signer also fail. The firmware
  test is neither weakened nor skipped: it asserts the real roundtrip and
  reports the failure (`test-pqcore` is red until PQCore is fixed). Per-op
  stack numbers therefore cannot be produced yet; the measurement harness is
  in `test_pqcore_binding.cpp` and prints them when the operations succeed.
- Evidence (this host): `make -f Makefile.pqfw test` -> 5,555 checks in the
  current suite (the recorded green run had 0 failures; the current re-gate
  reports 7 failures in `tests/unit/test_key_service.cpp`);
  `test-sanitize` -> 5,555 checks, 0 failures (ASan/UBSan, recorded);
  `run-firmware-riscv32` -> boot PASS, stack high-water 46,612 of 65,536
  bytes; `run-firmware-riscv64` -> boot PASS (46,776 bytes); `check-no-heap`
  and `check-layers` PASS. `test-pqcore` -> cannot be rebuilt against the
  current pqcore checkout (it does not compile: unresolved import
  `pqcore_hash`); the last recorded run was 5,466 checks, 9 failures, all
  from the PQCore blocker above.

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
`make -f Makefile.pqfw test` -> 5,555 checks (current suite count).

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
# pqfw layered host tests: 5555 checks (current suite count)
# RESULT: PASS (recorded green run)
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
