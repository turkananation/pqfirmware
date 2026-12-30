# Boot flow, PQCore integration and host simulation

Status: host simulation only. No hardware has been tested, no firmware
product exists, and no MISRA, FIPS, CC or EUCC compliance is claimed.

This complements `ARCHITECTURE.md` (layer rules) and `HARDWARE_EVIDENCE.md`
(what is hardware-blocked). The layered tree under `include/pqfw/` and
`src/` is the one described here; the older `include/pqfirmware/` host-sim
tree is separate.

## 1. Boot image format

`include/pqfw/boot/image_header.hpp` defines a 256-byte signed header
followed by the payload:

| Offset | Field |
| --- | --- |
| 0x00 | magic `PQFW` (`0x50514657`) |
| 0x04 | header version |
| 0x08 | image SVN (anti-rollback counter) |
| 0x0C | target SKU mask |
| 0x10 | image size (payload bytes) |
| 0x14 | signature algorithm id (ML-DSA-65/87, LMS, HSS) |
| 0x18 | SHA3-256 of the payload (32 bytes) |
| 0x38 | CRC-32C over bytes 0x00..0x37 |
| 0x3C | 196-byte signature field |

The signature field holds either an inline signature or a `SIG1` descriptor
(36 bytes) pointing at a detached signature appended after the payload. All
integers are big-endian, and struct offsets are compile-time asserted.

## 2. Verification flow

`ImageVerifier::verify` in `src/boot/image_verifier.cpp`:

1. Parse the header and validate magic, version, known signature algorithm,
   non-zero bounded image size, SKU mask and header CRC.
2. Bound the payload by the declared size.
3. Locate the inline or detached signature; a descriptor must match the
   header algorithm, start exactly after the payload and have non-zero length.
4. Hash the payload through `IHashProvider` and compare in constant time with
   the header hash.
5. Verify the signature over the header prefix (bytes 0x00..0x37) and the
   payload through `ISignatureVerifier`.
6. Return `VerifiedImage { svn, image_size, algorithm }`.

`AntiRollback` enforces SVN monotonicity and `MeasurementLog` records the
digest chain. The boot-stage enum (`BootRom -> BootStage1 -> BootStage2 ->
Application`) and `is_valid_handoff` exist in
`include/pqfw/boot/boot_stage.hpp`, but the handoff predicate is not yet used
by the boot flow: the current host-sim application drives the FIPS lifecycle
directly. Wiring an explicit `BootChain` state machine is the next boot slice.

## 3. PQCore integration

The engine is injected as a function table plus an opaque module handle
(`include/pqfw/abi/pqcore_ffi.hpp`), so the freestanding image has no
link-time dependency on PQCore.

- `PqcoreHashProvider` calls `pqcore_module_sha3_256`.
- `PqcoreSignatureVerifier` calls `pqcore_mldsa65_verify`,
  `pqcore_mldsa87_verify`, `pqcore_lms_verify` or `pqcore_hss_verify`.
  LMS/HSS have no context parameter, so the header prefix and payload are
  staged into a bounded buffer and verified as one message.
- The RV32 engine table binds the full shim `PqcoreEngineApi` (97 entries):
  SHA-256/SHA3-256/SHAKE/Keccak, ML-DSA-44/65/87, ML-KEM-512/768/1024,
  SLH-DSA (all SHA2/SHAKE parameter sets plus 128f hash variants), LMS/HSS
  verify, and experimental/non-approved FN-DSA and HQC. The shim also exports
  the four shim-only hash extensions (`pqfw_shim_sha384/512`,
  `pqfw_shim_sha3_384/512`). The fresh 2026-12-30 RV32 normal whole-boot
  high-water is `0xB314` = 45,844 bytes of the 64 KiB budget (RV64 `0xA898` =
  43,160 B).
- The service indicator (0 approved / 1 non-approved) is recorded, not
  overridden.
- The freestanding image passes a null engine table and fails closed; the
  `test-pqcore` host binary links the real `libpqcore_ffi.a`.

The module lifecycle is: `pqcore_module_create` -> integrity check ->
self-tests -> `pqcore_module_instantiate_drbg` (entropy from the BSP;
PQCore owns entropy policy) -> `pqcore_module_finalize` -> operational
services (SHA-256, SHA3-256, random bytes, ML-KEM, ML-DSA, LMS/HSS verify).
Failures latch through `ErrorLatch`, invoke the zeroize controller and leave
the module in the error state. The FIPS state machine is driven through
PowerOn -> EarlyHwInit -> IntegrityCheck -> PreOpSelfTests -> Operational.

## 4. Host simulation

Everything below is host simulation, not silicon:

```sh
make -f Makefile.pqfw test          # unit + fault-injection tests on bsp/sim_host
make -f Makefile.pqfw test-pqcore   # same suite linked against real PQCore
make -f Makefile.pqfw test-sanitize # ASan + UBSan
make -f Makefile.pqfw firmware      # freestanding ELF (linker/host_sim.ld)
make -f Makefile.pqfw run-firmware  # execute the ELF
make -f Makefile.pqfw stack         # -fstack-usage against the 64 KiB budget
make -f Makefile.pqfw check         # layers, ABI, no-heap, stack, MISRA baseline, run

# Cross-architecture targets, one section each below:
make -f Makefile.pqfw run-firmware-riscv32      # section 7
make -f Makefile.pqfw run-firmware-riscv64      # section 8
make -f Makefile.pqfw run-firmware-aarch64      # section 9
make -f Makefile.pqfw run-firmware-s390x        # section 10
make -f Makefile.pqfw run-firmware-arm-cortexm3 # section 11

cmake -S cmake/pqfw -B build-pqfw-cmake -G Ninja
cmake --build build-pqfw-cmake
ctest --test-dir build-pqfw-cmake --output-on-failure
```

`bsp/sim_host/` models the 64 KiB MMIO window, clock, entropy, one-way OTP,
NVM, IPC FIFOs, watchdog, reset and tamper. It models policy, not timing or
silicon. The freestanding ELF is a real `-nostdlib` image with a trapped
heap, a 64 KiB stack region, a CSP region and a canary guard page;
`bsp/sim_host/startup.cpp` provides `_start` for x86_64/aarch64/s390x and
exits by syscall with the application pass code. It is not cycle-accurate.

Not simulated: real timing, PUF/OTP physics, power loss, fault injection on
silicon, HIL. Those remain hardware-blocked and are recorded in
`HARDWARE_EVIDENCE.md`.

## 5. Next slice

Implement `BootChain` on top of `BootStage`/`is_valid_handoff`: an ordered
state machine that only accepts the documented handoff, refuses regressions
and unknown stages, and is exercised by unit tests (forward chain, skipped
stage, regression, terminal application). Then use it in the host-sim boot
path and record it in this document.

## 6. Result

Status: implemented and wired into the host-sim boot path. Host simulation
only; no hardware validation and no compliance claim.

`BootChain` lives in `include/pqfw/boot/boot_chain.hpp` with
`src/boot/boot_chain.cpp`:

- `BootChain()` starts at `BootStage::kBootRom`.
- `current()` returns the current stage.
- `advance(BootStage next)` accepts only `is_valid_handoff(current(), next)`.
  A skip, regression, repeated stage, unknown enum value or any handoff after
  `Application` returns `Error::kInvalidState` and leaves the stage unchanged.
- `is_terminal()` is true in `BootStage::kApplication`.

It is used by the host-sim boot path: `boot_to_operational` in
`src/app/main_loop.cpp` advances `BootRom -> BootStage1 -> BootStage2 ->
Application` alongside the FIPS lifecycle (reset vector and clock bring-up,
integrity check, pre-operational self tests) and requires the terminal stage
before the session continues. The freestanding image still passes a null
PQCore engine table and fails closed; `BootChain` has no engine dependency.

Unit tests: `tests/unit/test_boot_chain.cpp` (28 checks, registered in
`tests/unit/main.cpp`) covers the forward chain to application, skipped
stage, regression, repeated stage, unknown value and terminal-stage
rejection.

Commands run in the host simulation:

| Command | Result |
| --- | --- |
| `make -f Makefile.pqfw test` | PASS: 3298 checks, 0 failures |
| `make -f Makefile.pqfw test-sanitize` | PASS: 3298 checks, 0 failures (ASan + UBSan) |
| `make -f Makefile.pqfw firmware` | PASS: freestanding ELF linked |
| `make -f Makefile.pqfw run-firmware` | PASS: exit 0 |
| `make -f Makefile.pqfw check-layers` | PASS: 86 files |
| `make -f Makefile.pqfw check-abi` | PASS: pqcore, pqforge_hal, pqfoundry mirrors |
| `make -f Makefile.pqfw check-no-heap` | PASS: 1 ELF, 1 linker script |
| `make -f Makefile.pqfw check-stack` | PASS: worst static depth 1024 / 65536 bytes |
| `make -f Makefile.pqfw check-misra` | Baseline recorded (cppcheck 0 findings; clang-tidy 416 findings on 40 TUs from the existing compile database). No MISRA compliance claim. |

This result supersedes the "not yet used" note in section 2 and the
next-slice entry in section 5.

## 7. Result - RV32IMAC boot under qemu-system-riscv32 (M1)

Status: implemented and run. qemu models a generic RISC-V `virt` machine, not
the PQForge device: this proves a real bare-metal RISC-V entry, linker script,
startup and UART/test-exit path. It says nothing about timing, interrupts,
power, tamper or the PQ accelerator.

Files added:

| File | Purpose |
| --- | --- |
| `bsp/qemu_riscv32/startup.cpp` | `_start`: installs `sp` from `_estack`, copies `.data`, clears `.bss`, calls `pqfw_boot_main`, writes the SiFive test finisher |
| `bsp/qemu_riscv32/boot.cpp` | boot main: UART banner, runs the shared application session, returns the pass code |
| `bsp/qemu_riscv32/uart16550.hpp/.cpp` | polled 8N1 16550 TX on UART0 at `0x1000_0000` (diagnostics only) |
| `bsp/qemu_riscv32/freestanding/` | minimal `<cstddef>`, `<cstdint>`, `<climits>`, `<type_traits>`, `<array>`: the bare-metal toolchain ships no libstdc++ headers, and these are the only ones the RV32-linked subset needs |
| `linker/qemu_riscv32.ld` | qemu `virt` layout: RAM at `0x8000_0000`, code/rodata/data/bss, CSP and canary reservations, 64 KiB stack, heap trap |

`Makefile.pqfw` gained `firmware-riscv32` and `run-firmware-riscv32`. The image
is built with `riscv64-unknown-elf-g++ -march=rv32imac -mabi=ilp32
-msmall-data-limit=0 -ffreestanding -fno-exceptions -fno-rtti -nostdlib`, the
same `-Werror` warning set as the host build, and reuses the host-sim
application session and `bsp/sim_host/freestanding_support.cpp`
(memcpy/memset/memmove/memcmp). `-msmall-data-limit=0` keeps `gp`-relative
small-data addressing out of the image, so startup does not need to set `gp`.

Memory layout (`linker/qemu_riscv32.ld`; qemu `virt`):

| Region | Address | Size |
| --- | --- | --- |
| RAM (whole image) | `0x8000_0000` | 1 MiB claimed of qemu's 128 MiB |
| `.text` (start of image, entry `_start`) | `0x8000_0000` | code in this build |
| `.rodata` (`_srodata`..`_erodata`) | after `.text` | constants; PMP read-only |
| `.data`, `.bss` | after `.rodata` | mutable state |
| `.csp_ram` | after `.bss` | full 16 KiB reservation; PMP RW, no execute |
| `.stack` | after `.csp_ram` | 64 KiB (normative budget) |
| `.canary` | above the stack | 4 KiB guard window; PMP no access |
| UART0 16550 | `0x1000_0000` | 8 byte-wide registers |
| SiFive test finisher | `0x0010_0000` | one 32-bit word |

PMP (`bsp/qemu_riscv32/pmp.cpp`) programs six locked TOR entries at boot:
RWX below `.rodata` (ROM, UART and CLINT stay reachable in machine mode),
read-only `.rodata`, RW data/`.bss`, RW no-execute CSP, RW stack, and a
no-access guard page. The trap self-test probes the guard with a 4-byte load
and routes the resulting access fault through `FaultHandler`.

Commands (riscv64-unknown-elf-g++ 13.2.0, qemu-system-riscv32 8.2.2):

```sh
make -f Makefile.pqfw firmware-riscv32
make -f Makefile.pqfw run-firmware-riscv32
```

`run-firmware-riscv32` expands to:

```sh
qemu-system-riscv32 -machine virt -bios none -kernel build-pqfw/rv32/pqfw_firmware_rv32.elf -nographic
```

UART output:

```text
PQFirmware M1: RV32IMAC on qemu-system-riscv32 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
boot: PASS
```

qemu exit code: **0**. `_start` writes `0x5555` to the test finisher on a pass.
On failure it writes `(code << 16) | 0x3333`, which qemu turns into exit code
`code` (a throwaway stub writing `0x0005_3333` was verified to exit 5).

Regression: `make -f Makefile.pqfw test` still passes (3298 checks, 0
failures) and `make -f Makefile.pqfw firmware` still links and exits 0.

Limitations: no interrupts, timer, MMU/PMP or PQ accelerator are exercised;
the CSP and canary regions are reservations without hardware protection on
qemu; the current image has empty `.data`/`.bss`, and startup handles both
when they become non-empty.

## 8. Result - RV64GC boot under qemu-system-riscv64 (M1)

Status: implemented and run. Like section 7, qemu models a generic RISC-V
`virt` machine, not the PQForge device: this proves a real bare-metal 64-bit
RISC-V entry, linker script, startup and UART/test-exit path, nothing about
timing, interrupts, power, tamper or the PQ accelerator.

Files added:

| File | Purpose |
| --- | --- |
| `bsp/qemu_riscv64/startup.cpp` | RV64 `_start`: installs `sp` from `_estack`, copies `.data` with `ld`/`sd`, clears `.bss`, calls `pqfw_boot_main`, writes the SiFive test finisher |
| `bsp/qemu_riscv64/boot.cpp` | boot main: UART banner, shared application session, pass code |
| `linker/qemu_riscv64.ld` | qemu `virt` RV64 layout: RAM at `0x8000_0000`, 8-byte-aligned sections, CSP/canary reservations, 64 KiB stack, heap trap |

The 16550 UART driver (`bsp/qemu_riscv32/uart16550.*`) and the freestanding
header shims (`bsp/qemu_riscv32/freestanding/`) are reused unchanged: the
qemu `virt` UART is the same device and the shims are toolchain-generic.
`Makefile.pqfw` gained `firmware-riscv64` and `run-firmware-riscv64`.

The image is built with `riscv64-unknown-elf-g++ -march=rv64gc -mabi=lp64d
-mcmodel=medany -msmall-data-limit=0 -ffreestanding -fno-exceptions
-fno-rtti -nostdlib` and the same `-Werror` warning set as the host build.
`-mcmodel=medany` is required on RV64: the image is linked at `0x8000_0000`,
outside the signed 32-bit range that medlow absolute addressing
sign-extends correctly.

Memory layout (`linker/qemu_riscv64.ld`; qemu `virt`):

| Region | Address | Size |
| --- | --- | --- |
| RAM (whole image) | `0x8000_0000` | 1 MiB claimed of qemu's 128 MiB |
| `.text` (start of image, entry `_start`) | `0x8000_0000` | 2776 bytes in this build |
| `.data`, `.bss`, `.csp_ram` | after `.text` | 0 bytes each in this build |
| `.stack` | after `.bss` | 64 KiB (normative budget) |
| `.canary` | above the stack | reservation, 0 bytes used |
| UART0 16550 | `0x1000_0000` | 8 byte-wide registers |
| SiFive test finisher | `0x0010_0000` | one 32-bit word |

Commands (riscv64-unknown-elf-g++ 13.2.0, qemu-system-riscv64 8.2.2):

```sh
make -f Makefile.pqfw firmware-riscv64
make -f Makefile.pqfw run-firmware-riscv64
```

`run-firmware-riscv64` expands to:

```sh
qemu-system-riscv64 -machine virt -bios none -kernel build-pqfw/rv64/pqfw_firmware_rv64.elf -nographic
```

UART output:

```text
PQFirmware M1: RV64GC on qemu-system-riscv64 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
boot: PASS
```

qemu exit code: **0** (same test-finisher contract as section 7).

Limitations: the same as section 7 - no interrupts, timer, MMU/PMP or PQ
accelerator; CSP/canary are reservations, not enforced guards; qemu is not
the device.

## 9. Result - aarch64 Linux user-mode under qemu-aarch64

Status: implemented and run. This is **not bare metal**: the firmware ELF is
a static Linux process executed by qemu user-mode emulation of the aarch64
instruction set. It exercises the same firmware session and the aarch64
`_start` exit path; there is no boot ROM, no MMU setup, no UART and no
device.

`Makefile.pqfw` gained `firmware-aarch64` and `run-firmware-aarch64`. The
target reuses the native host-sim sources, flags and `linker/host_sim.ld`;
only the compiler changes to `aarch64-linux-gnu-g++`. ELF identity:
`ELF 64-bit LSB executable, ARM aarch64, statically linked`, entry
`0x10000000`.

Commands (aarch64-linux-gnu-g++ 13.3.0, qemu-aarch64 8.2.2):

```sh
make -f Makefile.pqfw firmware-aarch64
make -f Makefile.pqfw run-firmware-aarch64
```

`run-firmware-aarch64` expands to:

```sh
qemu-aarch64 -L /usr/aarch64-linux-gnu build-pqfw/aarch64/pqfw_firmware_aarch64.elf
```

Observed output: none - the host-sim application has no console. Exit code:
**0**, which is the application pass code: `_start` exits through the Linux
`svc 0` path (`exit`, syscall 93) with the return value of `pqfw_app_main`.
A throwaway probe returning 5 was verified to exit 5 under qemu-aarch64, so
a failing session fails the make target.

Limitations: qemu user-mode is a Linux process, not a device or a bare-metal
boot; no MMIO, interrupts or privilege levels are exercised beyond what the
host-sim BSP models in software.

## 10. Result - big-endian s390x Linux user-mode under qemu-s390x

Status: implemented and run. Same shape as section 9, and this is the
**big-endian execution evidence**: the ELF is `ELF 64-bit MSB executable,
IBM S/390, statically linked` (entry `0x10000000`) and executes the whole
firmware session on a big-endian guest. It is a Linux process under qemu
user-mode, not bare metal.

`Makefile.pqfw` gained `firmware-s390x` and `run-firmware-s390x`, built with
`s390x-linux-gnu-g++` from the same sources, flags and `linker/host_sim.ld`.
`bsp/sim_host/startup.cpp` gained the s390x exit path (`svc 0` with `r1 = 1`
for `exit` and the pass code in `r2`).

Commands (s390x-linux-gnu-g++ 13.3.0, qemu-s390x 8.2.2):

```sh
make -f Makefile.pqfw firmware-s390x
make -f Makefile.pqfw run-firmware-s390x
```

`run-firmware-s390x` expands to:

```sh
qemu-s390x -L /usr/s390x-linux-gnu build-pqfw/s390x/pqfw_firmware_s390x.elf
```

Observed output: none (no console in the host-sim application). Exit code:
**0**. A throwaway probe returning 5 was verified to exit 5 under qemu-s390x.

Limitations: the same as section 9. Byte-order-dependent code paths run
because the guest is big-endian; the simulated MMIO window is byte-oriented,
so it does not by itself model big-endian register semantics.

## 11. Result - Cortex-M3 under qemu-system-arm (MPS2 AN385)

Status: implemented and run. qemu models an ARM MPS2 AN385 board with a
Cortex-M3; it is not the PQForge device. This is a small bring-up image, not
a product bootloader: no MPU, no interrupt priorities, no watchdog.

Files added:

| File | Purpose |
| --- | --- |
| `bsp/qemu_arm_mps2/startup.cpp` | 16-entry Cortex-M3 vector table, reset handler (`sp` from `_estack`, `.data` copy, `.bss` clear), default fault handler |
| `bsp/qemu_arm_mps2/boot.cpp` | boot main: semihosting banner, shared application session, pass code |
| `bsp/qemu_arm_mps2/semihosting.hpp` | minimal ARM semihosting calls (`SYS_WRITE0`, `SYS_EXIT`) behind `bkpt 0xAB` |
| `linker/qemu_arm_mps2.ld` | `mps2-an385` layout: FLASH at `0x0000_0000`, RAM at `0x2000_0000`, `.vectors` first, CSP/canary reservations, 64 KiB stack, heap trap |

`Makefile.pqfw` gained `firmware-arm-cortexm3` and `run-firmware-arm-cortexm3`.
The image is built with `arm-none-eabi-g++ -mcpu=cortex-m3 -mthumb
-mfloat-abi=soft -ffreestanding -fno-exceptions -fno-rtti -nostdlib` and the
same `-Werror` warning set.

Memory layout (`linker/qemu_arm_mps2.ld`):

| Region | Address | Size |
| --- | --- | --- |
| FLASH (vectors, code, rodata) | `0x0000_0000` | 4 MiB mapped; 64-byte `.vectors` + 2212-byte `.text` used |
| RAM (`.data`, `.bss`, `.csp_ram`) | `0x2000_0000` | 4 MiB mapped; 0 bytes each in this build |
| `.stack` | `0x2000_0000` | 64 KiB (normative budget) |
| `.canary` | `0x2001_0000` | reservation, 0 bytes used |

Commands (arm-none-eabi-g++ 13.2.1, qemu-system-arm 8.2.2):

```sh
make -f Makefile.pqfw firmware-arm-cortexm3
make -f Makefile.pqfw run-firmware-arm-cortexm3
```

`run-firmware-arm-cortexm3` expands to:

```sh
qemu-system-arm -machine mps2-an385 -nographic -semihosting -kernel build-pqfw/arm/pqfw_firmware_cortexm3.elf
```

Observed output:

```text
PQFirmware M1: Cortex-M3 on qemu-system-arm mps2-an385
console: ARM semihosting, no UART
boot: PASS
```

qemu exit code: **0**. A pass stops the target with the semihosting
`ADP_Stopped_ApplicationExit` reason; any other reason makes qemu exit
non-zero (the fail path was verified to exit 1 with a temporary probe).

Limitations: ARM semihosting is a debugger channel, not a UART, and on real
silicon it exists only with a debugger attached. No MPU, SysTick, interrupts
or power management are exercised; the CSP/canary regions are reservations.

