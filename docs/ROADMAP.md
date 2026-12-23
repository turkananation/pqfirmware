# pqfirmware roadmap

Status: **planning only.** No hardware has been tested, no firmware product
exists, and no MISRA, FIPS, CC, or EUCC compliance is claimed. The claim
boundary in the root README applies to everything here.

This file records the owner-locked plan as of 2026-12-22 and the phase gates
that follow from it. The register and ABI detail comes from
`pqforge_hal/register_schema.toml` and `pqcore/docs/planning/`; this document
does not restate numbers that those sources own.

## 1. Locked decisions

The fourteen decisions below are locked. Changing one requires an explicit
owner decision and an update to this table; a phase cannot quietly relax one.

| # | Area | Locked decision | Consequence |
| ---: | --- | --- | --- |
| 1 | Embedded stack | The normative worst-case stack budget is **64 KiB** (65,536 bytes) per supported operation. | Measured per-algorithm values stay as measured (ML-KEM worst case is <= 40 KiB); 40 KiB is a measurement, never the budget. Linker stack regions and budget checks use 64 KiB. **Amended 2026-12-23 (ADR 0008):** 64 KiB is the floor; a platform may declare a larger budget only with a documented RAM map. |
| 2 | Entropy | **`pqcore-entropy` owns entropy.** | The platform supplies raw bytes through the callback. SP 800-90B startup and continuous health tests, SHAKE256 conditioning, and the fail-latched adapter stay in `pqcore-entropy`. Firmware implements no fallback RNG; a failing or stalled source halts key generation and hedged signing. |
| 3 | FIPS boundary | **The cryptographic boundary is `pqcore-module` only, for now.** | Firmware, HAL, accelerator, and OTP are outside it and are never described as approved. Every firmware call enters through the C ABI and receives a service indicator. |
| 4 | `unsafe` | **`unsafe` is allowed only in isolated SIMD backend crates.** | Every other Rust crate forbids it. Each SIMD backend documents and inventories its unsafe blocks and is differentially tested against the portable kernel. |
| 5 | Repository location | **pqfirmware lives at `Projects/Rust/pqfirmware`.** | It is its own git repository with its own history and remote, placed inside the shared workspace root but outside the `pqcore` Cargo workspace. Paths in other repositories point here. |
| 6 | Bring-up order | **Host simulation -> Verilator co-simulation -> FPGA.** | No stage is skipped. The same test binary, protocol frames, and vectors run at each stage; an FPGA result without the matching simulation baseline is not accepted. |
| 7 | Rust toolchain | **Rust 1.100 is pinned.** | Every Rust repository pins `1.100.0` in `rust-toolchain.toml`. CI and local builds use the same toolchain with `--locked`; a floating stable is not acceptable. |
| 8 | HIL exit | **HIL requires 72 hours AND 100,000 vectors.** | Both conditions must hold on the FPGA target: 72 continuous hours without a protocol timeout or framing desync, and 100,000 executed test vectors. Either one alone is not an exit. |
| 9 | MMIO schema | **Regenerate the MMIO schema and fix overlaps.** | `pqforge_hal/register_schema.toml` is the single source. Generated Rust and C++ register files are committed and drift-checked. Windows, registers, and regions may not overlap, and layout asserts enforce it. The OTP/eFuse array is outside the mailbox RAM window. Descriptor rings are sized from the real 32-byte descriptor and 16-byte completion, not assumed sizes. |
| 10 | Firmware standard | **MISRA C++:2023 with a commercial checker.** | Firmware is written to MISRA C++:2023. Any compliance claim requires a qualified commercial static analyzer; open-source checkers are shift-left pre-gates only. Deviations are recorded with justification. |
| 11 | License | **Apache-2.0.** | pqfirmware is distributed under Apache-2.0. |
| 12 | Silicon path | **FPGA -> SKY130 MPW -> SKY90-FD.** | The FPGA prototype precedes the SKY130 multi-project-wafer prototype, which precedes SKY90-FD production. No production claim exists before SKY90-FD. |
| 13 | Certification | **FIPS 140-3 Level 3 plus Common Criteria / EUCC.** | These are targets, not certificates. The validated module version and operational environment are not frozen. |
| 14 | Phase order | **P0 first.** | P0 must meet its exit criteria before P1 starts. Later phases may be prepared, but not claimed as started. |

## 2. Standing boundaries

- Design and documentation stay vendor-neutral: role names only, no silicon,
  entropy, or tooling partner names in this repository.
- No certificate, validation, speedup, or side-channel claim exists without
  the artifact that proves it for that exact version and environment.
- Registry and roadmap rows remain `draft` until external evidence exists.
- Real hardware and device testing remain unverifiable in this environment
  until the relevant target exists.

## 3. Phases and exit criteria

The phases follow the locked order. No dates are given because laboratory and
foundry timing is external.

### P0 - Baseline, workspace reconciliation, and green checks

**Goal:** a reproducible baseline: the repository in its locked location, the
plan recorded, one MMIO schema, a 64 KiB stack budget, an audited toolchain,
and checks that pass or fail for stated reasons.

**Work:**

- Move pqfirmware to `Projects/Rust/pqfirmware`, preserving `.git`, history,
  and the existing remote; update references from other repositories.
- Record this roadmap with the fourteen locked decisions.
- Make `pqforge_hal/register_schema.toml` the single register source and
  regenerate the Rust contract and C++ header.
- Fix MMIO overlaps, move OTP/eFuse out of the mailbox RAM window, and size the
  descriptor and completion rings from the real ABI entries.
- Set the normative embedded stack budget to 64 KiB in `pqcore` scripts and
  documents while keeping measured per-algorithm values.
- Audit required tools, install everything installable without elevated
  privileges, and write `TOOLS.md` with exact remaining package commands.
- Re-run the affected checks and record exact results.

**Exit criteria:**

- `Projects/Rust/pqfirmware` is a git repository with the original history and
  remote unchanged; no stale path references remain in sibling repositories.
- This roadmap exists and lists exactly the fourteen locked decisions.
- `pqforge_hal/scripts/check-register-schema.sh` passes: generated files are
  fresh, the C++17 header compiles, OTP is outside the mailbox window, and the
  rings are 64 x 32 B (H2D) and 64 x 16 B (D2H).
- `pqforge_hal` workspace tests and lints pass.
- `pqcore` stack check reports every operation against a 64 KiB budget, and
  documents no longer state a 40 KiB budget.
- `TOOLS.md` lists installed versions and the exact `sudo apt-get install ...`
  commands still needed. No interactive sudo is run.
- `pqcore` format, lint, and stack gates pass; platform `run-local` checks pass
  or every skipped gate is reported with its reason.

### P1 - Freestanding core, FIPS lifecycle, and linker hardening

**Goal:** the freestanding foundation the rest of the firmware depends on.

**Work:** fixed-width types, `Result`, bounded span, constant-time helpers, and
guaranteed zeroization; the FIPS 140-3 lifecycle state machine with
Hamming-separated state constants and redundant checks; linker scripts that
trap the heap, isolate critical security parameters, reserve the 64 KiB stack,
and place a canary page.

**Exit criteria:**

- No heap symbols (`malloc`, `free`, `_sbrk`, `operator new`) in any firmware
  ELF; the link fails if one is pulled in.
- The state machine has a table-driven transition test including illegal
  transitions, and services are refused outside the operational state.
- Stack, canary, and CSP regions link at the documented addresses with static
  assertions.
- Host unit tests pass with sanitizers.

### P2 - Protocol engine, MMIO abstraction, host emulation

**Goal:** speak the HAL protocol in host simulation without hardware.

**Work:** frame codec, SPSC descriptor ring, command router, replay window,
and a host MMIO backend over shared memory that mirrors the generated register
contract.

**Exit criteria:**

- Frame decoder fuzzing finds no panic and no out-of-bounds access.
- ASan, UBSan, and MSan are clean on the host suite.
- The simulated register map matches `pqforge_hal_regs.hpp` offsets and sizes.
- Round-trip tests cover valid, truncated, oversized, and corrupted frames.

### P3 - Cryptographic integration, entropy, and Verilator co-simulation

**Goal:** bind the real cryptographic engine and entropy path, then verify the
protocol cycle-accurately.

**Work:** `pqcore` C ABI binding through opaque handles; LMS/XMSS
reserve-burn-commit state protection; `pqcore-entropy` health tests and QRNG
transport adapter; CAST/PCT hooks; golden-trace comparison under Verilator.

**Exit criteria:**

- Key generation refuses to run without a healthy entropy declaration.
- Torn-write and power-loss tests never reuse an OTS index.
- ACVP/KAT golden traces match bit-for-bit under Verilator.
- Service indicators are present on every response and correctly mark
  approved versus non-approved algorithms.

### P4 - Fault countermeasures, verified boot, and FPGA HIL

**Goal:** resist faults and run the complete system on the FPGA target.

**Work:** CFI step tokens, redundant inverted comparisons, MPU policy, stack
canary; signed image header, anti-rollback, measured boot; fault injection and
power-cut campaigns; FPGA HIL.

**Exit criteria:**

- Injected bit flips are detected 100% of the time in the fault campaign, with
  every detection leading to error-latched or zeroizing state.
- The power-loss matrix passes without index reuse or boot from an unverified
  image.
- HIL: **72 continuous hours AND 100,000 vectors** on the FPGA target, with
  logs retained and no protocol timeout or framing desync.
- Entropy health tests run continuously during HIL; a forced failure halts
  key generation and signing.

### P5 - Formal security review and certification evidence

**Goal:** produce reviewable evidence, not claims.

**Work:** commercial MISRA C++:2023 analysis with deviation records; constant-
time disassembly review across targets; FIPS 140-3 Level 3 evidence binder;
Common Criteria / EUCC evidence; Kani, Miri, fuzz, and sanitizer summaries.

**Exit criteria:**

- The commercial checker reports no undeviated mandatory or required MISRA
  violations; every deviation is recorded, justified, and reviewed.
- Constant-time review covers every secret-dependent path and records the
  variable-time inventory.
- FIPS 140-3 and CC/EUCC evidence indexes are complete against the frozen
  module version and operational environments.
- No document claims a certificate that does not exist.

### P6 - Silicon bring-up and pre-validation laboratory readiness

**Goal:** bring up the SKY130 MPW prototype.

**Work:** Caravel bring-up; PMP/MPU, clock tree, and Wishbone timing; OTP
provisioning; debug lock; regression on silicon; lab procedures and equipment.

**Exit criteria:**

- Boot, MMIO access, cryptography, entropy, and OTP provisioning work on the
  SKY130 prototype, with failures recorded rather than hidden.
- Debug ports are locked by OTP in production images.
- Regression suites run from a clean checkout and produce a signed log.
- The lab plan lists every remaining external measurement and its procedure.

### P7 - Tapeout signoff and production transition

**Goal:** close the pre-tapeout gate and move to SKY90-FD production.

**Work:** synthesis, floorplanning, CTS, place and route; DRC, LVS, ERC,
antenna; STA across PVT corners; gate-level SDF simulation; GDSII manifest.

**Exit criteria:**

- Zero DRC/LVS/ERC/antenna violations on the pinned PDK.
- STA closes on every PVT corner for functional and scan modes.
- Gate-level SDF simulation matches the golden vectors.
- The GDSII is hashed, the manifest is signed, and the release is tagged.
- Production transition to SKY90-FD is an owner decision backed by SKY130
  results, not an automatic step.

## 4. References

- `pqcore/docs/planning/INTEGRATION_DECISIONS.md` - owner answers to the
  cross-repository decision set.
- `pqcore/docs/planning/INTEGRATION_ROADMAP.md` - layer model, trust
  boundaries, ABI contracts, and milestones.
- `pqcore/docs/planning/PLATFORMS.md` - platform matrix, embedded budgets, and
  testing limits.
- `pqforge_hal/register_schema.toml` - register and ring geometry.
- `TOOLS.md` - installed tools and the commands still needed.
