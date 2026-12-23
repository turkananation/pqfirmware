# pqfirmware

C++17 firmware and host simulation for the PQForge accelerator boundary: the
boot, FIPS lifecycle, protocol, fault, and HAL layers that sit between a host
or ATE and the PQCore cryptographic module.

> **Status: host simulation only.** No hardware has been tested, no firmware
> product exists, and this repository makes no MISRA compliance claim. The
> firmware is the device side of the PQCore/PQForge stack; the cryptographic
> boundary is PQCore's `pqcore-module`. The plan and phase gates are in
> [`docs/ROADMAP.md`](docs/ROADMAP.md), and the repository family is at
> [github.com/turkananation](https://github.com/turkananation).

> **Claim boundary:** no FIPS 140-3, Common Criteria, or EUCC claim of any
> kind. The cryptographic boundary is `pqcore-module` in the sibling PQCore
> repository, not this firmware. No certificate or validation exists.

## Two trees in one repository

This repository currently contains two related but separately built trees:

| Tree | Location | What it is |
| --- | --- | --- |
| Host simulation skeleton | `include/pqfirmware/`, `src/*.cpp`, `tests/*.cpp` | The original HAL/accelerator/ring/command-router simulation and its unit tests |
| Layered firmware foundation | `include/pqfw/`, `src/{core,hal,abi,crypto,fips,protocol,boot,fault,app}/`, `bsp/`, `linker/`, `tests/unit/` | The layered core with boot chain, FIPS FSM, crypto service, fault handling, and multiple boot targets |

They share a repository but not a build: the root `Makefile` builds the
first tree, [`Makefile.pqfw`](Makefile.pqfw) builds the second. The original
tree remains for compatibility; new firmware work happens in the layered
tree.

## What the host simulation provides

For the original host-sim tree:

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

For the layered tree, [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) describes
the dependency matrix, the boot image format, the FIPS lifecycle, the crypto
service, the protocol codec, fault containment, and the BSP seams.

## What this is not

- Not a cryptographic implementation and not part of the pqcore boundary.
- Not MISRA C++:2023 compliant. No qualified MISRA checker has been run.
  `clang-tidy` does not implement MISRA; see [`docs/misra.md`](docs/misra.md)
  for the recorded baseline.
- Not validated, certified, or approved. No FIPS 140-3 claim of any kind.
- Not a hardware model: no timing, area, power, or silicon behaviour is
  modelled. The register window is a functional host simulation.
- Not a claim that any boot target is production-ready; the QEMU targets are
  bring-up evidence, not hardware validation.

## Quick start

Host tooling: a C++17 compiler, GNU Make, CMake + Ninja (optional), and
clang-tidy (optional, required only for `make tidy`).

```sh
# Host-simulation tree (root Makefile)
make test             # build with g++ and run host unit tests
make test-sanitize    # ASan + UBSan
make test-tsan        # ThreadSanitizer for the SPSC ring protocol
make tidy             # clang-tidy baseline (fails closed if not installed)
cmake -S . -B build-cmake -G Ninja && cmake --build build-cmake
ctest --test-dir build-cmake --output-on-failure

# Layered firmware tree (Makefile.pqfw)
make -f Makefile.pqfw test           # layered host unit tests
make -f Makefile.pqfw test-sanitize  # ASan + UBSan
make -f Makefile.pqfw firmware       # freestanding host-simulation ELF
make -f Makefile.pqfw run-firmware   # execute that ELF
make -f Makefile.pqfw check          # layers, ABI, no-heap, stack, MISRA-oriented, run
```

`Makefile.pqfw` also has QEMU targets for RISC-V 32/64, aarch64, s390x, and
Cortex-M3 (`firmware-*` / `run-firmware-*`), plus `test-pqcore` to link the
suite against the real PQCore C ABI. Recorded results for each target are in
[`docs/BOOT_AND_SIMULATION.md`](docs/BOOT_AND_SIMULATION.md).

Full environment setup, cross toolchains and prerequisites are in
[`docs/SETUP.md`](docs/SETUP.md); the target matrix, what each platform proves
and what QEMU does not model are in [`docs/PLATFORMS.md`](docs/PLATFORMS.md).

The compiler flags are MISRA-oriented (`-fno-exceptions -fno-rtti`, conversion
warnings as errors) but flags are not a compliance claim.

## Repository layout

```text
pqfirmware/
├── include/pqfirmware/     host-sim HAL, ring, register map, status (ABI 1)
├── include/pqfw/           layered headers: core, hal, abi, crypto, fips,
│                           protocol, boot, fault, app
├── src/                    host-sim sources and layered implementations
│   ├── core hal abi crypto fips protocol boot fault app
│   └── *.cpp              original host-sim sources
├── bsp/                    board support: sim_host plus target stubs
├── linker/                 host_sim and QEMU target linker scripts
├── tests/                  host-sim tests, layered unit tests, fault injection
├── cmake/                  pqfw and toolchain CMake modules
├── scripts/                ABI sync, layer dependency, MISRA baseline,
│                           no-heap, and stack-budget checks
├── docs/                   architecture, boot/simulation results, FIPS
│                           boundary, memory map, MISRA, roadmap
├── Makefile                host-simulation build
├── Makefile.pqfw           layered firmware build
└── CMakeLists.txt
```

## How to develop

- Core utilities and contracts go in `include/pqfw/core/` and `src/`.
- Each layer may include only what [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
  allows; `scripts/check_layer_deps.py` enforces the matrix on every quoted
  include.
- Hardware contracts in `include/pqfw/hal/` are pure abstract classes with a
  protected, non-virtual destructor; board details stay in `bsp/<target>/`.
- New tests go in `tests/` (host-sim) or `tests/unit/` and
  `tests/fault_inject/` (layered), and are picked up by the Makefiles.
- The vendored `pqforge_hal` header is not edited by hand. Re-run
  `scripts/sync-pqforge-hal-regs.sh` and commit the drift-check result when the
  sibling repository settles.

## Register-contract notes

- The vendored `pqforge_hal` header records its source tag and SHA-256 hashes
  in `include/pqfirmware/vendor/PROVENANCE`; regenerate it with
  `scripts/sync-pqforge-hal-regs.sh` after the HAL changes.
- Schema version 1 defines no tamper, watchdog, fault-injection, or ring
  head/tail doorbell registers. Those are modelled as simulator control APIs
  (`SimulatedHal::inject_fault`, `CommandRouter::arm_watchdog`) and ring-local
  state, never as invented MMIO offsets.
- ABI 1 has no CRC word in the 32-byte descriptor or 16-byte completion (word 7
  / word 3 are reserved-zero). The architecture sketch's trailing CRC-32C is
  therefore implemented as per-slot side-band integrity metadata in the ring,
  not by changing the ABI layout.

## Where evidence lives

- [`docs/BOOT_AND_SIMULATION.md`](docs/BOOT_AND_SIMULATION.md): boot flow and
  recorded QEMU/host results per target.
- [`docs/HARDWARE_EVIDENCE.md`](docs/HARDWARE_EVIDENCE.md): what is blocked and
  why (no RTL, FPGA, or silicon), and what host evidence exists instead.
- [`docs/FIPS_BOUNDARY.md`](docs/FIPS_BOUNDARY.md): lifecycle FSM, state
  encoding, service indicator, and the claim boundary.
- [`docs/MEMORY_MAP.md`](docs/MEMORY_MAP.md): linker regions, stack budget,
  no-heap assertions, MMIO window.
- [`docs/MISRA_BASELINE.md`](docs/MISRA_BASELINE.md) and
  [`docs/MISRA_DEVIATIONS.md`](docs/MISRA_DEVIATIONS.md): recorded baseline and
  deviations, not approvals.
- [`docs/FIRMWARE_REQUIREMENTS.md`](docs/FIRMWARE_REQUIREMENTS.md): functional
  requirements and stateful-signature storage design.
- [`docs/README.md`](docs/README.md): the full document index.

## License

Apache-2.0. The full text is in [`LICENSE`](LICENSE).
