# Capabilities at a glance

Status snapshot, 2026-12-30. This is a readable inventory of what PQFirmware can
do today and what evidence backs it. It is not a compliance result: no
hardware has been tested and no FIPS 140-3, CC, EUCC or MISRA claim is made.

## What the firmware is

A C++17 firmware and host-simulation stack for the device side of the
PQCore/PQForge boundary: secure boot, the FIPS lifecycle, a crypto service,
fault containment, a HAL and BSP models, a transport/command session, and
stateful-signature key/state storage. The cryptographic boundary lives in
PQCore (`pqcore-module`), not here.

## Boot and trust

- A 256-byte signed image header carries magic, version, SVN, SKU mask, image
  size, signature algorithm, a SHA3-256 payload hash, CRC-32C and either an
  inline signature or a `SIG1` descriptor to a detached one.
- The verifier parses and validates the header, bounds the payload, hashes it,
  compares the digest in constant time, and verifies the signature over the
  header prefix and payload.
- Anti-rollback enforces the SVN, a measurement log records boot digests, and
  `BootChain` enforces the fixed stage order (BootROM, Stage1, Stage2,
  Application).
- PQCore provides the hash and signature operations through an injected
  function table. A freestanding image without a table fails closed instead of
  trusting anything.
- RV32 secure boot verifies SHA3-256 + LMS, HSS and ML-DSA-65 inside the 64 KiB
  stack budget (normal whole boot 45,844 B `0xB314`; RV64 43,160 B `0xA898`).
  ML-DSA-44/65/87, ML-KEM, SLH-DSA, LMS/HSS and experimental/non-approved
  FN-DSA/HQC are all exposed through the shim engine table and measured under
  64 KiB (123 RV32 ops, 119 RV64 ops, max 39,844 B / 40,312 B HQC-256 encaps).

## Platforms actually executed

| Target | How | Result |
| --- | --- | --- |
| x86_64 host simulation | native freestanding ELF | exit 0 |
| RV32IMAC | `qemu-system-riscv32 -machine virt` | boot PASS, traps, secure boot |
| RV64GC | `qemu-system-riscv64 -machine virt` | boot PASS |
| aarch64 | `qemu-aarch64` user-mode | exit 0 |
| s390x (big-endian) | `qemu-s390x` user-mode | exit 0 |
| Cortex-M3 | `qemu-system-arm -machine mps2-an385` | boot PASS via semihosting |

FPGA and ASIC flows are build/config only; see `HARDWARE_EVIDENCE.md` and
`../pqcore/docs/HARDWARE_ENABLEMENT.md`.

## Runtime and security services

- **Traps and interrupts (RV32):** machine trap vector, timer interrupt,
  windowed watchdog, `ecall`, illegal-instruction routing through the fault
  handler with CFI tokens.
- **FIPS lifecycle:** PowerOn, EarlyHwInit, IntegrityCheck, PreOpSelfTests,
  Operational; self-test schedule, error latch, zeroize controller, service
  indicator.
- **Crypto service:** PQCore-backed SHA-256, SHA3-256, random bytes, ML-KEM,
  ML-DSA and LMS/HSS verification; CAST and PCT runners; key-slot table;
  entropy manager; DRBG manager with a declared source, reseed window and
  fail-closed latching.
- **Stateful signatures:** two-slot MACed NVM journal, reserve-before-sign with
  a non-copyable `ReservationToken`, OTP block floor, torn-write rejection and
  power-loss-safe recovery.
- **Attestation:** signed quote over SVN, stage count, nonce and measurement
  digest, with replay and rollback rejection.
- **A/B update:** generation/CRC metadata, trial boot, recovery, SVN floor and
  a power-loss matrix.
- **Transport:** CRC-framed UART command session, answered on qemu with a
  verified LMS quote.
- **Lifecycle:** fuse thermometer, debug/production lockdown, and
  production-mode fault-injection lock.
- **Fault containment:** canary, CFI chain, MPU/PMP, fault-injection tests.
- **Memory:** 64 KiB normative stack, 16 KiB CSP region, no heap, per-target
  linker scripts.

Last recorded suite: 5,654 checks, 0 failures (`make -f Makefile.pqfw test-pqcore`,
2026-12-30), ASan/UBSan clean on prior recorded runs, qemu RV32/RV64/ARM/AArch64
green. See `BOOT_AND_SIMULATION.md` and `POST_BOOT_IMPLEMENTATION.md` for
per-target evidence.

## Two host-simulation trees

The original tree (`include/pqfirmware/`, root `Makefile`) and the layered tree
(`include/pqfw/`, `Makefile.pqfw`) are built separately. The original tree
models the HAL, rings and command router; the layered tree is where boot, FIPS,
protocol, fault and app layers live.

## Documentation map

- `README.md`, `SETUP.md`, `PLATFORMS.md` - what this is, how to build it,
  where it runs.
- `ARCHITECTURE.md` - layers and dependency rules.
- `BOOT_AND_SIMULATION.md` - boot flow and recorded platform results.
- `POST_BOOT_IMPLEMENTATION.md` - items 1-8 evidence.
- `RTL_COSIM_AND_ACCELERATION.md` - items 9-12 contract and results.
- `FIRMWARE_REQUIREMENTS.md` - FR-* requirements and stateful storage.
- `FIPS_BOUNDARY.md`, `FAULT_MODEL.md`, `MEMORY_MAP.md` - security contracts.
- `HARDWARE_EVIDENCE.md` - what is blocked and why.
- `MISRA_BASELINE.md`, `MISRA_DEVIATIONS.md`, `misra.md` - MISRA-oriented
  baseline, explicitly not a compliance result.
- `README.md` in this directory - the full index.
