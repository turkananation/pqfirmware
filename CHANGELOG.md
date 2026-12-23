# Changelog

All notable changes to this repository, grouped from `git log --oneline`.
The format follows [Keep a Changelog](https://keepachangelog.com/) 1.1.0.

There are no releases and no tags yet, so everything is under `[Unreleased]`
and no date is claimed for any entry. The layered firmware reports version
0.2.0 through `include/pqfw/config.hpp`; that constant is not a release tag.

## [Unreleased]

### Added

- Host-simulation skeleton for the PQForge HAL: descriptor and completion ABI,
  SPSC rings, the 64 KiB register window and the bounded command router, with
  a MISRA-oriented C++ baseline. (`809a465`)
- Firmware bring-up scaffolding: fault handling with CFI chaining, the FIPS
  lifecycle state machine, linker hardening and the MISRA baseline record.
  (`d40c721`)
- `BootChain` state machine paired with the FIPS boot milestones. (`4cbcf1b`)
- RV32IMAC boot on `qemu-system-riscv32 virt`, including startup, linker
  script, UART and the SiFive test-finisher exit path. (`a3f5d0c`)
- RV64GC, aarch64 user-mode, big-endian s390x user-mode and Cortex-M3
  (`mps2-an385`) boot targets. (`6b7fe86`)
- RV32 machine-mode traps, the authenticated NVM state journal and the DRBG
  manager. (`c479533`)
- Post-boot items 1 and 5-8: RV32 secure boot, measured-boot attestation,
  A/B update with anti-rollback, framed transport and the device lifecycle with
  debug lockdown. (`a24cfd4`)
- Key generation and signing service: `KeyVault` typed key slots whose secret
  bytes live only in caller-supplied CSP storage, `PqcoreKeyService` over the
  PQCore C ABI (ML-DSA 44/65/87, ML-KEM 512/768/1024, SLH-DSA-128f,
  export-public and release) and command protocol `0x0010`-`0x0016` with
  replay coverage and entropy latching.
- Accelerator HAL software datapath: the Keccak sponge (absorb/squeeze over the
  permutation) and ML-KEM/ML-DSA NTT kernels behind `IKernelAccelerator`, with
  descriptor execution through the shared-I/O window; the CSR stub keeps
  returning a typed `kUnsupported`.

### Changed

- The transport payload bound grew from 4096 to 24576 bytes so one frame can
  carry the largest PQCore C ABI output (the 17,088-byte SLH-DSA-128f
  signature).

- The README was rewritten and a documentation index added. (`9a1e460`)
- The requirements list and the stateful-signature (LMS/XMSS/HSS) storage design
  were recorded. (`fb3fe34`)
- The FPGA/ASIC mapping for the firmware plan was recorded. (`a7f9624`)
- RTL co-simulation and accelerator enablement (items 9-12) were planned.
  (`dd9a47a`)

### Security

- No security release exists. The claim boundary is unchanged: no FIPS 140-3,
  Common Criteria or EUCC claim, and no MISRA compliance claim. The
  MISRA-oriented baseline is recorded, not approved
  (`docs/MISRA_BASELINE.md`, `docs/MISRA_DEVIATIONS.md`).

### Documentation

- Developer-facing setup, platform, contribution and security documents, plus
  the Apache-2.0 license file, were added to make the public repository
  developer-ready. (`f13b53f`)

## Notes

- Entries summarize committed history only; uncommitted working-tree changes
  are not listed.
- Short hashes refer to commits in this repository (`git show <hash>`).
