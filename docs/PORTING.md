# Porting pqfirmware to a new BSP/platform

Status: host simulation and QEMU bring-up only. No hardware has been tested
and no platform is certified. This guide describes what the existing targets
do; it does not claim that a port has been validated.

A "target" in this repository is one triple of:

1. `bsp/<target>/` - startup code, console/exit, and any HAL drivers;
2. `linker/<target>.ld` - memory regions, stack, CSP, canary, heap trap;
3. a block of variables and rules in `Makefile.pqfw`.

The existing targets are the best reference:
`bsp/sim_host` (host freestanding ELF, also cross-compiled for aarch64 and
s390x user-mode), `bsp/qemu_riscv32`, `bsp/qemu_riscv64` and
`bsp/qemu_arm_mps2`.

---

## 1. What a target must provide

| Concern | Contract | Required? | Current examples |
| --- | --- | --- | --- |
| Startup / entry | `_start` (ELF) or the Cortex-M vector table + `Reset_Handler` | Yes | `bsp/sim_host/startup.cpp`, `bsp/qemu_riscv32/startup.cpp`, `bsp/qemu_riscv64/startup.cpp`, `bsp/qemu_arm_mps2/startup.cpp` |
| Linker script | `linker/<target>.ld` | Yes | `linker/host_sim.ld`, `linker/qemu_riscv32.ld`, `linker/qemu_riscv64.ld`, `linker/qemu_arm_mps2.ld` |
| Console and test exit | UART, semihosting, or a host syscall | Yes, to report pass/fail | 16550 UART (`bsp/qemu_riscv32/uart16550.*`), ARM semihosting (`bsp/qemu_arm_mps2/semihosting.hpp`), Linux `exit` syscall (`bsp/sim_host/startup.cpp`) |
| Clock | `hal::IClock` | Only if the app uses deadlines | `bsp/sim_host/sim_clock.hpp`; RV32 uses the CLINT `mtime` directly (`bsp/qemu_riscv32/traps.cpp`) |
| Entropy | `hal::IEntropy` | Only if the app uses the DRBG | `bsp/sim_host/sim_entropy.hpp`, `bsp/qemu_riscv32/qemu_test_entropy.hpp` (test sources, not RNGs) |
| MMIO | `hal::IMmio` over the 64 KiB window | Only if the app touches the accelerator | `bsp/sim_host/sim_mmio.*`; QEMU targets do not provide it |
| Watchdog | `hal::IWatchdog` | Only if the app arms one | `bsp/sim_host/sim_watchdog.hpp`; RV32 models the window on the CLINT tick (`bsp/qemu_riscv32/traps.cpp`) |
| Reset | `hal::IReset` | Only if the app requests a reset | `bsp/sim_host/sim_reset.hpp`; QEMU targets have no reset driver |
| OTP | `hal::IOtp` | Only for anti-rollback/lifecycle/journal floor | `bsp/sim_host/sim_otp.hpp`; no QEMU target |
| NVM | `hal::INvm` | Only for journal/A-B storage | `bsp/sim_host/sim_nvm.hpp`; no QEMU target |
| Tamper | `hal::ITamper` | Only for the tamper response path | `bsp/sim_host/sim_tamper.hpp`; no QEMU target |
| IPC | `hal::IIpc` | Optional | `bsp/sim_host/sim_ipc.hpp` |

The shared application session (`pqfw_app_main`) does not use the accelerator
window, NVM, OTP or tamper; that is why a QEMU target can boot with only a
UART and a startup. A BSP that wants the journal, A/B update or accelerator
must supply the matching driver first.

---

## 2. Startup

Rules the existing startups follow (comments in each file):

- The entry is `_start` (ELF targets) or `Reset_Handler` (Cortex-M), and it is
  referenced by the linker script (`ENTRY(_start)` / `ENTRY(Reset_Handler)`)
  and kept by `KEEP(*(.text._start))` or `KEEP(*(.text.reset))`.
- On bare-metal ELF targets, nothing may touch the stack before `sp` is
  installed: the startup is a `naked` function with basic inline assembly.
- Copy `.data` from `_sidata` to `_sdata`..`_edata`, then zero
  `_sbss`..`_ebss`. QEMU loads segments at their virtual addresses, so the copy
  is a no-op there, but it keeps a different LMA correct
  (`bsp/qemu_riscv32/startup.cpp`).
- Call the application (`pqfw_boot_main` on QEMU targets, `pqfw_app_main` on
  the host ELF), then report the return code and park forever. `main` must
  never return into garbage.
- On x86_64 the host startup re-aligns `rsp` before calling the application,
  because process entry alignment differs from the callee-entry convention
  (`bsp/sim_host/startup.cpp`).
- Cortex-M: the vector table must be the first FLASH section because the core
  reads the initial SP and reset PC from its first two words
  (`bsp/qemu_arm_mps2/startup.cpp`, `linker/qemu_arm_mps2.ld`).

The host and user-mode targets use the Linux exit syscall: syscall 60
(`exit`) on x86_64, `svc #0` with `x8 = 93` on aarch64, and `svc 0` with
`r1 = 1` on s390x (`bsp/sim_host/startup.cpp`).

---

## 3. Console and exit contract

Every image must make a failure visible to the runner.

| Target kind | Mechanism | Pass / fail |
| --- | --- | --- |
| Host / user-mode Linux ELF | `exit` syscall with the app return code | Exit 0 is pass; otherwise the `pqfw::Error` value |
| RISC-V QEMU targets | SiFive test finisher at `0x0010_0000` | `0x5555` exits 0; `(code << 16) \| 0x3333` exits `code` |
| Cortex-M3 QEMU | ARM semihosting `SYS_EXIT` | `ADP_Stopped_ApplicationExit` exits 0; `ADP_Stopped_RunTimeErrorUnknown` exits non-zero |
| RISC-V UART | 16550 at `0x1000_0000`, polled 8N1 | Diagnostics and the framed command transport |

Semihosting is a debugger channel, not a UART: on real silicon it exists only
with a debugger attached (`bsp/qemu_arm_mps2/semihosting.hpp`).

---

## 4. Linker script

The scripts share one shape; copy the closest one and adapt the memory map.

```ld
ENTRY(_start)
_stack_size = 0x10000; /* this platform's row of config/stack_budgets.txt */

MEMORY
{
    RAM (rwx) : ORIGIN = 0x80000000, LENGTH = 1M
}

SECTIONS
{
    .text : ALIGN(4)
    {
        _stext = .;
        KEEP(*(.text._start))
        *(.text .text.*)
        . = ALIGN(4);
        _etext = .;
    } > RAM

    .data : ALIGN(4)
    {
        _sdata = .;
        *(.data .data.*)
        . = ALIGN(4);
        _edata = .;
    } > RAM
    _sidata = LOADADDR(.data);

    .bss (NOLOAD) : ALIGN(4) { _sbss = .; *(.bss .bss.*) *(COMMON) _ebss = .; } > RAM
    .csp_ram (NOLOAD) : ALIGN(4) { _scsp = .; *(.csp_ram .csp_ram.*) _ecsp = .; } > RAM
    .stack (NOLOAD) : ALIGN(16) { _sstack = .; . = . + _stack_size; _estack = .; } > RAM
    .canary (NOLOAD) : ALIGN(4) { _scanary_start = .; KEEP(*(.canary)) _scanary_end = .; } > RAM

    /DISCARD/ : { *(.heap*) *(.malloc*) *(.init_array*) *(.fini_array*) *(.eh_frame*) }

    ASSERT(SIZEOF(.csp_ram) <= 16K, "ERROR: critical security parameter RAM exceeds its 16 KiB region")
    ASSERT(_estack <= _scanary_start, "ERROR: stack allocation infringes the canary region")
    ASSERT(_stack_size >= 0x10000, "ERROR: stack reservation is below the 64 KiB floor")
    ASSERT(_stack_size == 0x10000, "ERROR: stack reservation must equal the declared budget")
    ASSERT(SIZEOF(.stack) == _stack_size, "ERROR: stack reservation was not fully realized")
    ASSERT(!DEFINED(malloc), "ERROR: heap allocator linked into firmware")
    ASSERT(!DEFINED(_Znwm), "ERROR: operator new linked into firmware")
    ASSERT(!DEFINED(_ZdlPv), "ERROR: operator delete linked into firmware")
}
```

(Adapted from `linker/qemu_riscv64.ld`; the RV32 script additionally splits
`.rodata` so PMP can map it read-only, and the host script defines regions
`ROM`, `RAM`, `CSP`, `CANARY`.)

Rules, all enforced by assertions or by the startup code:

- **Stack**: exactly the platform's declared budget, and never below the
  64 KiB floor (`docs/ROADMAP.md` decision 1, ADR 0008). Add the platform to
  `config/stack_budgets.txt` and reserve that row in the script; the static
  checker runs against the same table. The example above declares the floor.
- **No heap**: discard heap/malloc sections and assert that no allocator
  symbol is defined. `scripts/check_no_heap.py` repeats the check on the ELF
  and on the sources.
- **CSP**: a dedicated 16 KiB region (`pqfw::kCspRegionBytes`); on RV32 the
  whole 16 KiB is reserved so PMP can map it read/write, never execute.
- **Canary**: a guard region above the stack (`pqfw::kCanaryPageBytes` is
  4 KiB); on RV32 a 4 KiB window is added so PMP has a non-empty no-access
  region.
- **Alignment**: RV32 uses 4-byte units because its startup copies with
  `lw`/`sw`; RV64 uses 8-byte units (`ld`/`sd`) and keeps the RISC-V 16-byte
  stack alignment; Cortex-M uses 4-byte units.
- **Entry**: the startup section is kept first in `.text`, and the entry symbol
  is named by `ENTRY`.

`docs/MEMORY_MAP.md` records the host-sim addresses.

---

## 5. HAL drivers

Each driver implements one interface from `include/pqfw/hal/`. See
`docs/API.md` for the operations and error models.

- **Clock (`IClock`)**: monotonic ticks and ticks-per-second. The host tests
  use `SimClock`; the RV32 BSP reads the CLINT `mtime` directly for the UART
  idle timeout. A target that needs `deadline_after_ms` should provide one.
- **Entropy (`IEntropy`)**: raw bytes plus a health verdict and declared
  min-entropy. A deterministic test source is not an RNG and is never a
  fallback. Policy (health tests, conditioning, DRBG) belongs to
  `pqcore-entropy`; firmware only forwards bytes (`docs/ROADMAP.md`
  decision 2).
- **MMIO (`IMmio`)**: a bounds- and alignment-checked window over the
  accelerator. Offsets come from the generated `pqforge_hal` header through
  `abi/`; never retype an offset. `bsp/common/reg_accessor.hpp` is the only
  sanctioned integer-to-register-pointer conversion (`Reg32`/`Reg8`,
  deviation DEV-MMIO-001).
- **Watchdog (`IWatchdog`)**: windowed - a kick before the window opens is a
  violation. The host model returns `kPolicyDenied` for a window violation
  (`bsp/sim_host/sim_watchdog.hpp`); the RV32 bring-up models the window on
  the CLINT tick because QEMU `virt` has no watchdog device.
- **Reset (`IReset`)**: read and clear the cause, request a normal reset and a
  zeroize reset.
- **OTP (`IOtp`)**: one-way; a burn is an OR and clearing a bit is rejected.
- **NVM (`INvm`)**: record-level power-fail atomic writes; `sync()` must verify
  a committed write.
- **Tamper (`ITamper`)**: a source bitmask; clearing is only honoured after
  zeroization.
- **IPC (`IIpc`)**: optional bounded word channels.

On a real platform, OTP/NVM/tamper should be backed by the actual eFuse,
flash and tamper hardware. On the QEMU targets they do not exist, which is why
the journal, A/B update and lifecycle are host-tested modules
(`docs/POST_BOOT_IMPLEMENTATION.md`).

---

## 6. The Makefile.pqfw target pattern

Each target is a block of variables plus rules. The RV64 block is the
smallest example (`Makefile.pqfw` lines 113-135 and 288-303; the source list
is elided with `...` here for readability):

```make
RISCV64_CXX ?= riscv64-unknown-elf-g++
RISCV64_QEMU ?= qemu-system-riscv64
RISCV64_ARCH := -march=rv64gc -mabi=lp64d -mcmodel=medany -msmall-data-limit=0
RV64_BUILD := $(BUILD)/rv64
RV64_ELF := $(RV64_BUILD)/pqfw_firmware_rv64.elf
RV64_SOURCES := src/app/main_loop.cpp ... bsp/qemu_riscv64/startup.cpp \
	bsp/qemu_riscv64/boot.cpp bsp/qemu_riscv32/uart16550.cpp \
	bsp/sim_host/freestanding_support.cpp
RV64_OBJECTS := $(patsubst %.cpp,$(RV64_BUILD)/%.o,$(RV64_SOURCES))
RV64_FLAGS := $(COMMON_FLAGS) $(RISCV64_ARCH) -ffreestanding -fno-stack-protector \
	-fno-pie -fno-asynchronous-unwind-tables -fno-unwind-tables \
	-ffunction-sections -fdata-sections -DPQFW_FREESTANDING_IMAGE -Ibsp -nostdlib

firmware-riscv64: $(RV64_ELF)

run-firmware-riscv64: firmware-riscv64
	$(RISCV64_QEMU) -machine virt -bios none -kernel $(RV64_ELF) -nographic

$(RV64_BUILD)/%.o: %.cpp $(HEADERS)
	mkdir -p $(dir $@)
	$(RISCV64_CXX) $(CPPFLAGS) $(RV64_FLAGS) -c $< -o $@

$(RV64_ELF): $(RV64_OBJECTS) linker/qemu_riscv64.ld
	$(RISCV64_CXX) $(CPPFLAGS) $(RV64_FLAGS) -T linker/qemu_riscv64.ld \
		-Wl,--gc-sections -Wl,--build-id=none -Wl,--no-warn-rwx-segments \
		-Wl,-Map=$(RV64_BUILD)/pqfw_firmware_rv64.map $(RV64_OBJECTS) -o $@
```

Also add both phony names to the `.PHONY` list at the top of `Makefile.pqfw`.
Conventions worth keeping:

- `?=` for tool names so they can be overridden; `:=` for flags.
- `-Ibsp` so sources can include `"common/..."` and `"<target>/..."`.
- The shared `$(COMMON_FLAGS)` (`-std=c++17 -fno-exceptions -fno-rtti`, the
  `-Werror` warning set) applies to every firmware target.
- `-nostdlib` for bare-metal targets; `-ffreestanding`; no PIE; no unwind
  tables; `-ffunction-sections -fdata-sections` plus `--gc-sections`.
- Target-specific defines (for example `-DPQFW_HAVE_PQCORE_RV32`) belong in
  that target's flags, not in common code.
- The ELF rule depends on the linker script; the object rule on `$(HEADERS)`.

Toolchain notes:

- RV32 and RV64: `-msmall-data-limit=0` keeps `gp`-relative small-data
  addressing out of the image, so startup does not need to initialize `gp`.
  RV64 additionally needs `-mcmodel=medany` because the image is linked at
  `0x8000_0000`, outside the signed 32-bit range that medlow addressing
  sign-extends correctly.
- Cortex-M3: `arm-none-eabi-g++ -mcpu=cortex-m3 -mthumb -mfloat-abi=soft`.
- The QEMU cross images need no libc; the bare-metal toolchain ships no
  libstdc++ headers, so `bsp/qemu_riscv32/freestanding/` provides the few
  standard headers the RV32/RV64 subset needs.
- The RV32 image links `rust/pqcore_rv32_shim` (cargo, target
  `riscv32imac-unknown-none-elf`), whose path dependencies require a
  `../pqcore` sibling checkout (`docs/SETUP.md` section 4).

A CMake port goes in `cmake/pqfw` (or a new subdirectory) rather than the
shared root project; see `cmake/pqfw/CMakeLists.txt`.

---

## 7. Toolchains (Ubuntu packages)

From `docs/SETUP.md`:

```sh
sudo apt-get install -y \
  build-essential cmake ninja-build \
  gcc-riscv64-unknown-elf g++-riscv64-unknown-elf qemu-system-misc \
  g++-aarch64-linux-gnu libc6-dev-arm64-cross qemu-user \
  g++-s390x-linux-gnu libc6-dev-s390x-cross \
  gcc-arm-none-eabi g++-arm-none-eabi qemu-system-arm
```

If a cross compiler is missing, only the matching `firmware-*` target fails;
the host targets still work.

---

## 8. Validation checklist

1. `make -f Makefile.pqfw firmware-<target>` links without pulling in a heap
   symbol (the linker assertions run at link time).
2. `make -f Makefile.pqfw run-firmware-<target>` exits 0.
   - RISC-V: the test finisher returns 0.
   - Cortex-M: the semihosting exit reason is `ADP_Stopped_ApplicationExit`.
   - User-mode: the process exit code is 0.
3. `make -f Makefile.pqfw test` still passes on the host.
4. Capture the command and its exact output in `docs/BOOT_AND_SIMULATION.md`
   (and update the index in `docs/README.md`).
5. Keep the claim boundary: a QEMU exit 0 proves the entry, linker, startup and
   console/exit path, not timing, power, tamper or the PQ accelerator.

---

## 9. Common pitfalls

| Symptom | Cause | Fix |
| --- | --- | --- |
| Corrupted stack or aligned-store crash at entry | `sp` not 16-byte aligned for the ABI | Align the stack in the linker script and/or at entry (the host startup re-aligns `rsp`) |
| Link error about `gp` or out-of-range `gp` access | Small-data addressing without `gp` setup | `-msmall-data-limit=0`, or initialize `gp` |
| RV64 relocation out of range | medlow addressing from `0x8000_0000` | `-mcmodel=medany` |
| Globals have wrong values | `.data` copied from the wrong address | Use `_sidata = LOADADDR(.data)` and copy to `_sdata` |
| Cortex-M jumps to garbage | `.vectors` not first in FLASH | Put `KEEP(*(.vectors))` first |
| QEMU never exits | No finisher / semihosting exit | Write the finisher word or call `SYS_EXIT` |
| Link fails on `malloc` / `operator new` | Heap section pulled in | Remove the dependency; do not weaken the assertion |
| RV32 PMP cannot protect constants | `.rodata` merged into `.text` | Keep a separate `.rodata` output section with `_srodata`/`_erodata` |
| Undefined `_start` | Entry section garbage-collected | `KEEP(*(.text._start))` and `ENTRY(_start)` |

---

## 10. What QEMU does not model

From `docs/PLATFORMS.md`: the accelerator, mailbox, rings and key vault; clock
accuracy, power, tamper, OTP/eFuse or PUF physics; caches, branch prediction
and side channels; and real entropy (the QEMU source is deterministic test
data). A port that exits 0 under QEMU has proved none of those.
