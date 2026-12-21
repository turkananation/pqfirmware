# pqfirmware host simulation skeleton

Status: **host simulation only.** No hardware has been tested, no firmware
product exists, and this directory is not a MISRA compliance claim. It is the
M1/M4 scaffold for the reserved `pqfirmware` design space described in
`docs/planning/INTEGRATION_ROADMAP.md`.

## What this is

A C++17 host simulation of the firmware-facing HAL/accelerator boundary:

- the native HAL status values (mirroring `pqforge_hal` ABI 1, never
  renumbered);
- the 32-byte descriptor and 16-byte completion layouts;
- a fixed-capacity single-producer/single-consumer ring;
- a simulated memory-mapped register window, shared I/O window, write-only
  key vault, sticky fault latch, and zeroize strobe;
- a deterministic, **non-cryptographic** simulated accelerator.

## What this is not

- Not a cryptographic implementation and not part of the pqcore boundary.
- Not MISRA C++:2023 compliant. No qualified MISRA checker has been run.
  `clang-tidy` does not implement MISRA; see `docs/misra.md`.
- Not validated, certified, or approved. No FIPS 140-3 claim of any kind.
- Not a hardware model. The memory map here is a small simulation budget, not
  the 64 KiB `pqforge_hal` map, and no timing, area, or power number is real.

## Build and test

```sh
make test        # build with g++ and run host unit tests
make tidy        # run clang-tidy if installed (fails closed otherwise)
cmake -S . -B build-cmake && cmake --build build-cmake && ctest --test-dir build-cmake
```

The compiler flags are MISRA-oriented (`-fno-exceptions -fno-rtti`, conversion
warnings as errors) but flags are not a compliance claim.
