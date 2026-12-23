# Setting up pqfirmware

This guide covers a Linux host (measured on Ubuntu 24.04, x86_64, 4 cores,
3.8 GiB RAM) and the optional cross toolchains used by the QEMU boot targets.
Nothing here needs a physical device.

## 1. Required host tools

- A C++17 compiler (`g++` or `clang++`)
- GNU Make
- Python 3 (only for the repository check scripts)

Optional:

- CMake and Ninja for the CMake build
- `clang-tidy` and `cppcheck` for the MISRA-oriented baseline
- `cbindgen` only if you regenerate the C header of a sibling project

## 2. Build and test the two trees

The repository has two separately built trees. Run both from the repository
root:

```sh
# Original host-simulation tree
make test
make test-sanitize          # ASan + UBSan
make test-tsan              # ThreadSanitizer for the ring protocol

# Layered firmware tree
make -f Makefile.pqfw test
make -f Makefile.pqfw test-sanitize
make -f Makefile.pqfw firmware
make -f Makefile.pqfw run-firmware
make -f Makefile.pqfw check
```

The CMake route:

```sh
cmake -S cmake/pqfw -B build-pqfw-cmake -G Ninja
cmake --build build-pqfw-cmake
ctest --test-dir build-pqfw-cmake --output-on-failure
```

## 3. Platforms and their toolchains

The boot targets are documented in [PLATFORMS.md](PLATFORMS.md). Their packages
on Ubuntu:

```sh
sudo apt-get install -y \
  build-essential cmake ninja-build \
  gcc-riscv64-unknown-elf g++-riscv64-unknown-elf qemu-system-misc \
  g++-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user \
  g++-s390x-linux-gnu libc6-dev-s390x-cross \
  gcc-arm-none-eabi g++-arm-none-eabi qemu-system-arm \
  clang-tidy cppcheck
```

`qemu-system-misc` provides both `qemu-system-riscv32` and
`qemu-system-riscv64` on Ubuntu; the user-mode emulators come from
`qemu-user`.

If a cross compiler is missing, the matching `firmware-*` target fails with
the compiler name in the error - the host-sim targets still work.

## 4. PQCore sibling (for `test-pqcore` and secure boot)

The layered tree can link the real PQCore C ABI and can verify boot images
with PQCore. Check out [PQCore](https://github.com/turkananation/pqcore) as a
sibling directory:

```text
Projects/
├── pqcore/
└── pqfirmware/
```

Then:

```sh
make -f Makefile.pqfw test-pqcore
```

The PQCore toolchain is pinned by its own `rust-toolchain.toml`; install Rust
through rustup and let PQCore select the version. Without the sibling checkout
the host-sim suite still builds and runs, but PQCore-linked tests are reported
as unavailable rather than silently skipped.

## 5. RTL co-simulation

The firmware-side Verilator bridge is developed against PQCore's CSR model.
It needs `verilator` plus the PQCore checkout above:

```sh
sudo apt-get install -y verilator
make -C ../pqcore/hw/sim/verilator run
```

See [RTL_COSIM_AND_ACCELERATION.md](RTL_COSIM_AND_ACCELERATION.md) for the
current state.

## 6. Sanity checks

```sh
make -f Makefile.pqfw test            # expect: pqfw layered host tests ... RESULT: PASS
make -f Makefile.pqfw run-firmware-riscv32   # expect: boot: PASS
make -f Makefile.pqfw run-firmware-riscv64   # expect: boot: PASS
make -f Makefile.pqfw run-firmware-s390x     # expect: exit 0 (big-endian, no console)
```

Recorded outputs for every target are in
[BOOT_AND_SIMULATION.md](BOOT_AND_SIMULATION.md).
