# Threat model

Status: design and host-simulation evidence only. No hardware has been tested,
no attack has been demonstrated or ruled out on real silicon, and no FIPS
140-3, Common Criteria or EUCC claim exists. This document reuses
`FAULT_MODEL.md` and `FIPS_BOUNDARY.md` for the mechanisms they already
describe; it does not repeat their tables.

Scope: the layered firmware (`include/pqfw/`, `src/`, `bsp/`). The original
host-simulation tree shares the repository but has its own build and tests.

---

## 1. Assets

| Asset | Why it matters | Where it lives today |
| --- | --- | --- |
| Stateful-signature leaf index, auth path and journal MAC key | Reusing a leaf destroys the security of LMS/XMSS/HSS | CSP region, authenticated NVM journal (`docs/FIRMWARE_REQUIREMENTS.md` section 3) |
| Device root key / KEK and wrapped keys | Protects every lower key | Planned: OTP/PUF root (`FR-KEY-05`, "planned") |
| Attestation signing key | Authenticates measured-boot quotes | Injected signer; test LMS key on RV32, ML-DSA in host tests |
| DRBG state and raw entropy | Prevents predictable keys and nonces | `crypto::DrbgManager`, `hal::IEntropy` |
| Firmware image authenticity and integrity | Prevents running attacker code | Signed header + payload hash + signature (`docs/IMAGE_SIGNING.md`) |
| Anti-rollback SVN and lifecycle/debug fuses | Prevents downgrade and debug access | OTP thermometer words, `boot::AntiRollback`, `boot::DeviceLifecycle` |
| FIPS lifecycle state and service indicator | The gate for cryptographic services | `fips::FipsFsm`, `fips::ServiceIndicator` |
| Measurement log and quotes | Remote attestation of what booted | `boot::MeasurementLog`, `boot::AttestationService` |
| Audit chain | Detectable record of public events | `protocol::AuditLog` (tested utility, not yet wired into the session) |
| Availability of signing | Exhaustion is a denial of service | `AbUpdateManager`, journal floor |

The cryptographic boundary itself is `pqcore-module` in the sibling PQCore
repository, not this firmware (`docs/FIPS_BOUNDARY.md`). Keys owned by PQCore's
module are therefore outside this asset table.

---

## 2. Adversaries

| Adversary | Capability assumed | What they could target |
| --- | --- | --- |
| Transport attacker | Controls bytes on the UART / host link: malformed, oversized, truncated, replayed or reordered frames | Frame decoder, command router, attestation policy |
| Malicious update / rollback attacker | Can supply an old but validly signed image, or corrupt update metadata | Anti-rollback, A/B update, recovery |
| Fault injector (physical) | Voltage/clock glitches, laser, EM; can flip bits in state, comparisons and latches | FIPS state, CFI chain, index comparator, boot decisions |
| Tamper attacker | Opens the package, manipulates debug, temperature, light, clock | Tamper source, zeroize response |
| NVM/OTP attacker | Can rewrite NVM and restore an old image; OTP bits only go 0 -> 1 | Journal replay/rollback, SVN floor |
| Debug-port attacker | Wants JTAG/SWD access after provisioning | Debug lock fuse |
| Power-loss attacker | Cuts power at any write point | Journal, A/B metadata, OTP floor |
| Side-channel observer | Measures timing, power or EM during secret operations | Treehash, MAC comparison, zeroization |
| Supply-chain/provisioning error | Wrong key, test key in production, unprovisioned device | Trust anchor, lifecycle |
| Faulty component | Entropy failure, torn writes, corrupted state | Entropy path, DRBG, journal |

---

## 3. Trust boundaries

```text
  untrusted bytes
        |
        v
  +-------------------+     +--------------------+     +-----------------+
  | host / transport  | --> | protocol + app     | --> | boot / crypto   |
  | (UART, socket)    |     | (frame, router,    |     | (policy)        |
  +-------------------+     |  attestation)      |     +--------+--------+
                            +--------------------+              |
                                                                v
  +-------------------+     +--------------------+     +-----------------+
  | debug interface   | --> | lifecycle fuses    |     | PQCore module   |
  | (locked by OTP)   |     | (OTP, one-way)     |     | via C ABI       |
  +-------------------+     +--------------------+     +-----------------+
                                                                ^
  +-------------------+     +--------------------+              |
  | NVM (rewritable)  | --> | journal / A-B      | -------------+
  | OTP (one-way)     |     | metadata           |
  +-------------------+     +--------------------+
```

- **Transport boundary**: every byte from the host is untrusted. The decoder and
  router validate magic, version, kind, reserved fields, bounded length and
  CRC before dispatch (`include/pqfw/protocol/`).
- **PQCore boundary**: the firmware calls the C ABI and records the service
  indicator; it does not re-implement the module's checks
  (`include/pqfw/abi/pqcore_ffi.hpp`, `docs/FIPS_BOUNDARY.md`).
- **Storage boundary**: NVM is rewritable and must be treated as attacker-
  controlled across a rollback; OTP is one-way and is the external floor
  (`docs/FIRMWARE_REQUIREMENTS.md` section 3.6).
- **Debug boundary**: the debug lock fuse is the only documented control;
  production mode additionally disables fault-injection hooks.
- **Attestation boundary**: the device signs a quote; nonce freshness and public
  key trust are the challenger's responsibility
  (`docs/POST_BOOT_IMPLEMENTATION.md` item 5).
- **Build/test boundary**: test keys and deterministic entropy are public test
  data, never production material (`bsp/qemu_riscv32/lms_test_signer.hpp`,
  `bsp/qemu_riscv32/qemu_test_entropy.hpp`).

The layer matrix (`docs/ARCHITECTURE.md`) is the in-firmware version of these
boundaries: `bsp/` cannot include `crypto/`, `protocol/`, `fips/` or `app/`;
`fault/` cannot include `fips/`; `protocol/` cannot include `boot/` or `app/`.

---

## 4. Mitigations that exist in this repository

All evidence below is host simulation or QEMU. "Tested" means a unit test or a
QEMU run exercises it, not that it resists a physical attacker.

### Boot and update

| Threat | Mitigation | Evidence |
| --- | --- | --- |
| Corrupted or forged image | 256-byte header validated (magic, version, SVN, SKU, size, algorithm, CRC-32C), SHA3-256 payload hash compared in constant time, signature over header prefix + payload | `src/boot/image_verifier.cpp`, `tests/unit/test_boot.cpp` |
| Engine missing or partial | Fail closed with `kNotInitialized`, never accept | `tests/unit/test_rv32_secure_boot.cpp`, RV32 boot run |
| Downgrade to an old signed image | Thermometer-coded OTP SVN counter, redundant in-RAM copy, poisoned on torn burn | `boot::AntiRollback`, `tests/unit/test_boot.cpp` |
| Stage skip or regression | `BootChain` accepts only the documented successor | `tests/unit/test_boot_chain.cpp` |
| Boot from an unverified update | A/B metadata with generation + CRC, trial boots, fallback, recovery | `boot::AbUpdateManager`, `tests/unit/test_ab_update.cpp` (host-tested module; not wired into the RV32 image) |
| Stale or replayed attestation | Sealed log, 32-byte nonce, SVN check, signature check, one quote per boot | `tests/unit/test_attestation.cpp` |
| Debug access in the field | Forward-only lifecycle fuses; Operational requires the debug lock | `boot::DeviceLifecycle`, `tests/unit/test_lifecycle.cpp` |

### Runtime and cryptographic state

| Threat | Mitigation | Evidence |
| --- | --- | --- |
| Illegal lifecycle transition | Table-driven FSM, dual-rail state, fault on an unknown event | `docs/FIPS_BOUNDARY.md`, `tests/unit/test_fips.cpp` |
| Latch corruption | Redundant inverted storage; clear only after zeroize | `docs/FIPS_BOUNDARY.md` |
| Secret remnants | Verified zeroization walk (0xAA/0x55/0x00) and `Zeroizing<T>` | `docs/FIPS_BOUNDARY.md`, `tests/unit/test_zeroize.cpp` |
| Unhealthy entropy | Refuse, never substitute; DRBG latches | `docs/ROADMAP.md` decision 2, `tests/unit/test_drbg.cpp` |
| Leaf reuse across power loss | Reserve-before-sign, move-only token, MAC, torn-slot rejection, OTP block floor, deterministic crash points | `docs/POST_BOOT_IMPLEMENTATION.md` items 3 and 12, `tests/unit/test_nvm_journal.cpp`, `tests/unit/test_boot_handoff.cpp` |
| Frame smuggling / parser bugs | Bounded lengths, reserved-zero checks, CRC, resynchronization | `tests/unit/test_protocol.cpp`, `tests/unit/test_transport.cpp` |
| Replay of transport sequences | `protocol::ReplayWindow` implements a 64-bit sliding window (`kAccepted`/`kReplay`/`kTooOld`/`kInvalid`) | `tests/unit/test_protocol.cpp`; not yet wired into the layered `CommandRouter` (the original host-sim router has its own replay rejection in `src/command_router.cpp`) |
| Tamper without response | Tamper source -> CFI-guarded fault handler -> zeroize + key retirement + reset request | `tests/unit/test_security_monitor.cpp` |

### Fault containment

Summarized from `docs/FAULT_MODEL.md`, which owns the detail: CFI step tokens
with an order-sensitive mixer, redundant inverted comparisons, a stack canary,
an MPU/PMP policy, redundant fault latching, and fault-injection unit tests
(single-bit flips of FIPS constants, corrupted dual-rail state, stuck zeroize,
torn OTP counter, corrupted latch, replay window wrap). The RV32 BSP programs
six locked PMP entries and probes the guard page (`bsp/qemu_riscv32/pmp.cpp`).

### Architecture and process

- Layer dependency enforcement (`scripts/check_layer_deps.py`).
- Foreign ABI drift checks (`scripts/check_abi_sync.py`).
- No-heap and 64 KiB stack gates (`scripts/check_no_heap.py`,
  `scripts/check_stack_budget.py`).
- `-Werror` with conversion and shadow warnings; no exceptions, no RTTI.
- MISRA-oriented baseline only - not a compliance result
  (`docs/MISRA_BASELINE.md`, `docs/MISRA_DEVIATIONS.md`).

---

## 5. Mitigations that are hardware-blocked or not yet implemented

| Gap | Why it is not closed today | What would close it | Source |
| --- | --- | --- | --- |
| Device root key from PUF/OTP | No device exists; `FR-KEY-05` is "planned" | Provisioned OTP/PUF on silicon | `docs/FIRMWARE_REQUIREMENTS.md` |
| Physical tamper detection | Only the wiring is host-tested; QEMU has no tamper device | Real tamper mesh/sensors plus campaign | `docs/HARDWARE_EVIDENCE.md` |
| Fault-injection resistance | Only deterministic bit-flip hooks in the host model | Laser/glitch campaign on the FPGA/silicon target | `docs/ROADMAP.md` P4 |
| Power-loss durability on real NVM | Deterministic error-return harness, memory models | Programmable power supply on hardware | `docs/HARDWARE_EVIDENCE.md` |
| Side-channel resistance | No target disassembly or taint analysis | Constant-time review on the target binary | `docs/ROADMAP.md` P5 |
| Entropy source characterization (SP 800-90B) | Owned by `pqcore-entropy`, not this repo | `pqcore-entropy` evidence package | `docs/HARDWARE_EVIDENCE.md` |
| MPU enforcement on silicon | Host `MpuPolicy::apply()` returns `kUnsupported`; PMP only on QEMU RV32 | Real MPU/PMP on the target | `bsp/qemu_riscv32/pmp.hpp`, `tests/unit/test_fault.cpp` |
| Debug lock on real fuses | Simulated OTP only | Real eFuse provisioning | `docs/POST_BOOT_IMPLEMENTATION.md` item 8 |
| Attestation key provisioning / device identity | No OTP/PUF is bound into the quote yet | Provisioning path | `docs/POST_BOOT_IMPLEMENTATION.md` item 5 |
| Recovery-image verification wiring | Policy exists; the recovery boot flow is future work | Wire `ImageVerifier` into recovery | `docs/FIRMWARE_REQUIREMENTS.md` `FR-BOOT-08` (planned) |
| Production journal MAC | Test MAC only; PQCore HMAC-SHA-256 is not exposed by the current C ABI, so the production binding fails closed | Expose HMAC through the ABI | `docs/POST_BOOT_IMPLEMENTATION.md` item 3 |
| HIL, TVLA and silicon testing | Need a board and a device | See `docs/HIL_PLAN.md` | `docs/HARDWARE_EVIDENCE.md` |

The entropy source, the PUF/OTP physics, the tamper sensors and the analog
front end are ASIC-only blocks; on FPGA they are behavioral models or external
parts, never production equivalents (`docs/FIRMWARE_REQUIREMENTS.md` section
8).

---

## 6. Residual risk accepted by the current evidence

- Test keys, fixed LMS leaves and deterministic entropy are used in the
  bring-up images; they are public and confer no security.
- QEMU is not the device: no timing, power, tamper or accelerator behavior is
  exercised.
- The journal MAC is a deterministic test MAC; the OTP is a memory model.
- No constant-time result exists for any target binary.
- No hardware evidence, no certification and no product exist.

Any of these becoming a product claim requires the corresponding external
evidence first (`docs/ROADMAP.md` sections 2 and 3).
