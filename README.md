# pqfirmware host simulation skeleton

Status: **host simulation only.** No hardware has been tested, no firmware
product exists, and this directory is not a MISRA compliance claim. It is the
M1/M4 scaffold for the `pqfirmware` design space described in
`../pqcore/docs/planning/INTEGRATION_ROADMAP.md`; the locked plan and phase
gates are in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## What this is

A C++17 host simulation of the firmware-facing HAL/accelerator boundary:

- the native HAL status values (mirroring `pqforge_hal` ABI 1, never
  renumbered);
- the 32-byte descriptor and 16-byte completion contracts, with size and
  offset assertions against the generated `pqforge_hal` register header;
- SPSC host-to-device and device-to-host descriptor rings sized from the real
  ABI entries (64 x 32 B and 64 x 16 B), with wrap, full/empty detection, an
  acquire/release memory-ordering protocol, and a CRC-32C side-band per slot
  for torn-write detection;
- the full 64 KiB memory-mapped register window from the regenerated
  `pqforge_hal` schema: control/status/IRQ, version and magic, scratch,
  descriptor and completion ring bases, mailbox payload, instruction RAM,
  shared I/O, write-only key vault, OTP/eFuse, zeroize strobe, and the sticky
  fault latch;
- a bounded command router with CRC validation, sequence replay/gap
  rejection, sticky-fault refusal, zeroize servicing, and a completion writer;
- a deterministic, **non-cryptographic** kernel engine.

The register constants are not duplicated: `include/pqfirmware/vendor/`
contains a verbatim copy of the generated `pqforge_hal_regs.hpp` with its
provenance and a sync/drift-check script (`scripts/sync-pqforge-hal-regs.sh`).

## What this is not

- Not a cryptographic implementation and not part of the pqcore boundary.
- Not MISRA C++:2023 compliant. No qualified MISRA checker has been run.
  `clang-tidy` does not implement MISRA; see `docs/misra.md` for the recorded
  baseline.
- Not validated, certified, or approved. No FIPS 140-3 claim of any kind.
- Not a hardware model: no timing, area, power, or silicon behaviour is
  modelled. The register window is a functional host simulation.

## Build and test

```sh
make test             # build with g++ and run host unit tests
make test-sanitize    # ASan + UBSan
make test-tsan        # ThreadSanitizer for the SPSC ring protocol
make tidy             # clang-tidy baseline (fails closed if not installed)
cmake -S . -B build-cmake -G Ninja && cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure
```

The compiler flags are MISRA-oriented (`-fno-exceptions -fno-rtti`, conversion
warnings as errors) but flags are not a compliance claim.

## Recorded assumptions

- The `pqforge_hal` working tree was mid-edit when the generated header was
  vendored (uncommitted schema, generator, and header). The copy is aligned to
  the header that existed at copy time, not to a released commit. Re-run
  `scripts/sync-pqforge-hal-regs.sh --check` when the sibling repository
  settles.
- Schema version 1 defines no tamper, watchdog, fault-injection, or ring
  head/tail doorbell registers. Those are modelled as simulator control APIs
  (`SimulatedHal::inject_fault`, `CommandRouter::arm_watchdog`) and ring-local
  state, never as invented MMIO offsets.
- ABI 1 has no CRC word in the 32-byte descriptor or 16-byte completion (word 7
  / word 3 are reserved-zero). The architecture sketch's trailing CRC-32C is
  therefore implemented as per-slot side-band integrity metadata in the ring,
  not by changing the ABI layout.
