# Platforms and boot targets

Everything on this page is emulation or host simulation. No physical PQForge
device, FPGA or silicon has been tested, and no platform is certified.

Recorded commands and outputs live in
[BOOT_AND_SIMULATION.md](BOOT_AND_SIMULATION.md). This page is the map.

## 1. Matrix

| Target | Architecture | Command | Execution | Proves | Does not prove |
| --- | --- | --- | --- | --- | --- |
| Host simulation | x86_64 (also aarch64/s390x user-mode) | `make -f Makefile.pqfw run-firmware` | Native Linux process, freestanding ELF, no heap | Firmware logic, FIPS lifecycle, linker/stack/heap traps | Anything about a real CPU or device |
| RV32IMAC | RISC-V 32-bit, bare metal | `make -f Makefile.pqfw run-firmware-riscv32` | `qemu-system-riscv32 -machine virt` | Real RV32 entry, startup, UART, traps/timer, secure boot with SHA3-256 + LMS/HSS | Timing, interrupts on silicon, the PQ accelerator |
| RV64GC | RISC-V 64-bit, bare metal | `make -f Makefile.pqfw run-firmware-riscv64` | `qemu-system-riscv64 -machine virt` | 64-bit RISC-V entry and boot | 64-bit accelerator behavior |
| aarch64 | AArch64, Linux user-mode | `make -f Makefile.pqfw run-firmware-aarch64` | `qemu-aarch64 -L /usr/aarch64-linux-gnu` | Architecture portability of the host-sim image | Bare-metal AArch64 boot |
| s390x | IBM Z, Linux user-mode, **big-endian** | `make -f Makefile.pqfw run-firmware-s390x` | `qemu-s390x -L /usr/s390x-linux-gnu` | Big-endian execution of the firmware logic | Bare-metal s390x |
| Cortex-M3 | ARMv7-M, bare metal | `make -f Makefile.pqfw run-firmware-arm-cortexm3` | `qemu-system-arm -machine mps2-an385` with semihosting | ARM startup, vector table, semihosting console | MPU, SysTick, interrupts, real UART |
| CSR co-simulation | RTL (Verilog) | `make -C ../pqcore/hw/sim/verilator run` | Verilator 5.x model of `pqforge_csr` | MMIO register contract shared with the HAL | A cryptographic accelerator datapath |
| FPGA | iCE40/ECP5 | see PQCore `hw/fpga/` | Bitstream build only | Synthesis, mapping, timing | A board run (no board is attached) |
| ASIC | SKY130 | see PQCore `hw/asic/` | Flow configuration only | Nothing yet | Any GDS or silicon result |

## 2. What QEMU does not model

- The PQForge accelerator, mailbox, rings or key vault.
- Clock accuracy, power, tamper, OTP/eFuse or PUF physics.
- Cache/TLB behavior, branch prediction or side-channel leakage.
- Real entropy: the QEMU entropy source is deterministic test data.

## 3. Host capability notes

- The full matrix runs on this host (4 cores, 3.8 GiB RAM) except Android
  emulator execution: the emulator requires at least 4 GiB of RAM and refuses
  to start below that.
- No s390x/riscv64 cross compiler is installed on this host by default; the
  CI job installs them. The user-mode QEMU binaries are present.
- Bare-metal targets need no operating system, but they do need the matching
  cross compiler (`riscv64-unknown-elf-g++`, `arm-none-eabi-g++`).

## 4. The two host-simulation trees

The original tree (`include/pqfirmware/`, `src/*.cpp`) runs only natively via
the root `Makefile`. The layered tree (`include/pqfw/`) runs on every target
above via `Makefile.pqfw`. They share a repository but not a build.

## 5. Related hardware documents

- [HARDWARE_EVIDENCE.md](HARDWARE_EVIDENCE.md): what is blocked and what
  would unblock it.
- [RTL_COSIM_AND_ACCELERATION.md](RTL_COSIM_AND_ACCELERATION.md): the
  firmware/RTL co-simulation contract and accelerator work.
- [MEMORY_MAP.md](MEMORY_MAP.md): linker regions and the per-platform stack budgets (ADR 0008).
