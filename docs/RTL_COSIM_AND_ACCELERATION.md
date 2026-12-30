# RTL co-simulation and accelerator enablement (items 9-12)

Status: plan. Host simulation only. No FPGA or silicon is attached, and no
hardware, timing, side-channel or certification claim is made.

This is the follow-on to `POST_BOOT_IMPLEMENTATION.md` (items 1-8). It records
the contract for items 9-12 so the implementation agent does not have to
invent it.

## 0. Present evidence

- Verilator 5.020 is installed.
- PQCore has a synthesizable CSR/mailbox stub (`hw/rtl/pqforge_csr.sv`) and a
  Verilator harness with 112 MMIO checks (`make -C hw/sim/verilator run` in
  the pqcore checkout).
- The register schema (`pqforge_hal/register_schema.toml`) is shared by the
  HAL, firmware and RTL; the firmware vendors the generated header.
- The firmware boots on x86_64 host-sim, RV32IMAC, RV64GC, aarch64 and s390x
  user-mode, and Cortex-M3; it has trap routing, a NVM journal and a DRBG
  manager.
- There is no accelerator datapath in RTL yet: the stub has registers only.

## 1. Item 9 - firmware to RTL co-simulation

Goal: drive the Verilated CSR model from the firmware's `IMmio` and compare
the same register accesses the HAL performs.

Transport decision:

| Option | Use | Why |
| --- | --- | --- |
| In-process link | Unit tests of the MMIO adapter | Fastest, but couples the firmware test binary to the Verilated model build. |
| AF_UNIX `SOCK_SEQPACKET` server | End-to-end host-sim and external tools | Decouples the firmware process from the RTL process, works when the firmware runs under qemu user-mode, and is inspectable. |
| Shared memory | Later, for high-rate traces | Needs locking and lifetime rules. |

Recommended: a `verilator_csr_server` in the PQCore hardware tree that wraps
the Verilated model and serves `{addr: u16, write: bool, wdata: u32} ->
{rdata: u32}` on a Unix socket, plus a firmware `VerilatorMmio` implementing
`hal::IMmio` with the same bounded request/response. The firmware must fail
closed when the server is absent, never fall back to a fake register read.

Acceptance: from the host-sim firmware, read `CSR_VERSION` (hardware id
`0x5046`, ABI 1), exercise a RW register, W1C tamper, the zeroize magic
strobe (one-cycle, cleared) and ring doorbells, and record the trace.

## 2. Item 10 - rings, DMA and acceleration

- H2D/D2H descriptor rings in the shared-I/O window, with head/tail
  doorbells, completion and error status, and interrupt delivery.
- DMA: the accelerator publishes descriptors; the firmware copies from the
  shared window through the HAL, never trusting device-supplied lengths.
- HAL kernels: bind `pqforge_hal` operations to PQCore's accelerator traits
  (`KeccakAccelerator`, `MlDsaAccelerator`, ...). Start with PQCore's
  software accelerators (bit-identical reference), then the CSR stub (which
  must return a typed "no datapath" error, never a wrong answer), then the
  RTL datapath when it exists.
- Ring and mailbox registers are already in the schema; no new MMIO map is
  needed for the first slice.

## 3. Item 11 - PMP/MPU and tamper

- RV32 PMP: enforce the CSP region (read/write, no execute), the stack guard
  (no access), and a read-only region for constants. QEMU honours PMP
  configuration even without a full MMU.
- Tamper: the BSP tamper source feeds `ITamper`; a tamper event must route
  through the fault responder to the zeroize controller and reset.
- Zeroize controller integration: verify that a tamper/fault request actually
  zeroizes the key slots and the journal MAC key, and that the state is not
  recoverable after reset.
- The MPU equivalent on Cortex-M is optional and only if the BSP is enabled.

## 4. Item 12 - power-loss and fault injection

- Deterministic crash points in every NVM journal write, the OTP floor
  update and the boot handoff, automated in the host tests: the invariant is
  that a leaf index is never reissued, and a torn slot is rejected by MAC.
- Fault injection on the index comparator: flip bits in the reserved/index
  values and in the comparison result; the redundant copies and CFI guards
  must detect it and latch, never sign.
- Tamper/fault responses covered by the same harness.
- Record every injected point and the observed action in the implementation
  document.

## 5. Skills for the implementation agent

`baremetal-startup`, `interrupts-and-exceptions-baremetal`, `linker-scripts`,
`mmio-and-bit-manipulation`, `modern-c-cpp-standards`,
`datasheet-and-refmanual-reading`, and `qemu-embedded-simulation` where the
qemu/Verilator boundary is involved.

## 6. Boundaries

- No claim that the RTL is a product, that the FPGA bitstream runs, or that
  qemu is the device.
- The CSR stub has no cryptographic datapath: an accelerator request must
  fail with a typed error until the datapath exists.
- The 64 KiB stack budget and the no-heap rule stay normative.
- Every item is documented with the exact command and observed output.

## 7. Results (items 9-12)

Status: host simulation and qemu only. These results are the honest record of
what the existing RTL and C ABI allow; nothing below is a silicon, timing,
power or side-channel claim.

### Item 9 result - firmware to RTL co-simulation: complete (CSR window, in-process)

Files:

- `bsp/sim_host/sim_verilator_mmio.hpp`, `bsp/sim_host/sim_verilator_mmio.cpp`
  - `bsp::VerilatorCsrMmio`, a `hal::IMmio` over PQCore's Verilated
    `pqforge_csr` model, compiled only into the co-simulation target.
- `tests/unit/test_verilator_cosim.cpp` - fail-closed checks in every build;
  live checks when the model is linked.
- `Makefile.pqfw` - `pqcore-verilator-model` and `test-verilator-cosim`.

Transport decision: in-process linking. PQCore's own Makefile was run (not
edited) to build `hw/sim/verilator/obj_dir`, and the firmware test binary links
`Vpqforge_csr__ALL.a` plus the generated `verilated.o`/`verilated_threads.o`.
The PQCore testbench runs first and validates the model (`PASS: 112 MMIO
checks`). The C++ test binary is built with RTTI enabled because Verilator
5.020 headers use `dynamic_cast`; the `-fno-rtti` firmware policy is unchanged
for every firmware target.

Command and observed output:

```sh
make -f Makefile.pqfw test-verilator-cosim
# ./build-pqfw/pqfw_tests_verilator
# pqfw layered host tests: 4441 checks, 0 failures
# RESULT: PASS
```

The live test reads `CSR.VERSION` = `0x50460001` (hardware id `0x5046`, ABI 1),
writes and reads back `CSR.COMMAND`, sets a tamper source and clears
`CSR.TAMPER_STATUS` write-one-to-clear, strobes the zeroize magic (observed one
cycle, state cleared) and drives the H2D head/tail doorbells, including through
`hal::MmioDoorbell`. Without the model the same adapter refuses every access
with `kUnsupported`.

Honest limit: only the 4 KiB CSR window is modeled; mailbox, shared I/O, key
vault and OTP are rejected as out of range rather than answered. The RTL is a
register stub with no datapath, and Verilator is not the device.

### Item 10 result - rings, DMA and acceleration: partial (sponge and NTT kernels bound in software, no datapath)

Files:

- `include/pqfw/hal/accelerator.hpp`, `src/hal/accelerator.cpp` - descriptor
  and completion ABI codecs and validation, `IDoorbell`/`MmioDoorbell`, SPSC
  H2D/D2H rings with head/tail doorbells and a CRC-32C side-band,
  `IrqDelivery`, bounded shared-I/O copies, and the accelerator contracts.
- `IKernelAccelerator` is the one kernel interface the firmware calls
  regardless of backend: `keccak_permute`, the Keccak sponge
  (`keccak_sponge`, absorb/squeeze over the permutation, with SHA3-256,
  SHAKE128 and SHAKE256 parameters), and `ntt_mlkem`/`ntt_mldsa` (forward and
  inverse).
- `SoftwareKernel` is the portable software datapath: a Keccak-f[1600]
  permutation, the sponge over it, and a quadratic-CRT NTT for both
  q = 3329 (ML-KEM) and q = 8380417 (ML-DSA).
- `SoftwareAccelerator` executes descriptors through the kernel over the
  shared-I/O window (`IMmio`): SHA3-256/SHAKE128/SHAKE256 and NTT/INTT
  opcodes. Without a shared-I/O binding or without a datapath it reports a
  typed `kUnsupported` completion; it never returns a fake answer.
- `rust/pqcore_accel_bridge/` - a no_std staticlib that instantiates PQCore's
  `SoftwareKeccakAccelerator` (the `KeccakAccelerator` trait) and exposes a
  checked C ABI; it consumes `../pqcore` by path and does not modify it.
  `PqcoreSoftwareKernel` binds it and inherits the sponge over that
  permutation.
- `CsrStubKernel`, `CsrStubAccelerator` - unchanged policy: the CSR stub has
  no datapath and every request is a typed `kUnsupported`.
- `tests/unit/test_accelerator.cpp`.
- `Makefile.pqfw` - `pqcore-accel-bridge` and `test-accel`.

Commands and observed output:

```sh
make -f Makefile.pqfw test
# pqfw layered host tests: 5405 checks, 0 failures
# RESULT: PASS
```

The tests cover NIST sponge vectors (SHA3-256(""), SHA3-256("abc"),
SHAKE128(""), SHAKE256("")), the NTT roundtrip, the CRT remainder of every
output pair checked against direct polynomial reduction, and a negacyclic
product computed in the transform domain and compared with schoolbook
multiplication. The descriptor path is driven over `SimMmio`: SHA3-256("abc")
executes through the kernel and its digest is checked, SHAKE128 output length
is honoured, and an ML-KEM NTT descriptor transforms 256 coefficients. The CSR
stub is driven over `SimMmio`: it consumes a descriptor from the H2D ring,
posts a failure completion on the D2H ring, returns a typed
`Error::kUnsupported` (never a successful fake completion), and its zeroize
request reaches the CSR magic strobe. `PqcoreSoftwareKernel`'s permutation
matches an independent reference when the bridge is linked.

The software NTT is the firmware's canonical quadratic-CRT representation
(pairs are residues modulo `x^2 - zeta^(2*bitrev(p)+1)`), verified by direct
polynomial remainder and by multiplying in the transform domain. It is
mathematically the ML-KEM/ML-DSA transform but not bit-identical to PQCore's
Montgomery-domain NTT; that differential stays with PQCore's own software
kernel.

Honest limit: the CSR stub still has no datapath, so no PQForge HAL operation
is executed by RTL, and co-simulation against a real Keccak/NTT datapath stays
blocked on PQCore RTL (`READINESS_PLAN.md` item 4). The rings are SPSC with the
slot CRC in firmware RAM, not hardware ring-RAM ECC; interrupt delivery is a
polled service routine, not wired to a trap; the "DMA" is a bounded copy
through the MMIO window with device lengths validated, not a DMA engine with
address translation.

### Item 11 result - PMP/MPU and tamper: complete (RV32 PMP, host-tested tamper wiring)

Files:

- `bsp/qemu_riscv32/pmp.hpp`, `bsp/qemu_riscv32/pmp.cpp` - six locked TOR
  entries: RWX below rodata (ROM/UART/CLINT/finisher), read-only constants,
  RW data/bss, RW no-execute CSP, RW stack, no-access guard page.
- `linker/qemu_riscv32.ld` - separate `.rodata` with `_srodata`/`_erodata`, a
  full 16 KiB CSP reservation and a 4 KiB guard window.
- `bsp/qemu_riscv32/traps.cpp` - programs PMP before the trap self-test and
  probes the guard page with a forced 4-byte load; the resulting load access
  fault is routed through `FaultHandler`.
- `include/pqfw/app/security_monitor.hpp`, `src/app/security_monitor.cpp` -
  `ZeroizeFaultResponder` (ZeroizeController + KeySlotTable + IReset) and
  `TamperMonitor` (BSP tamper source -> CFI-guarded FaultHandler).
- `tests/unit/test_security_monitor.cpp`.

Command and observed output:

```sh
make -f Makefile.pqfw run-firmware-riscv32
# pmp: PASS (rodata RO, csp RW/NX, guard no-access)
# traps: ticks=0x00000009 ... faults=0x00000003
# traps: PASS
# boot: PASS
# stack high-water: 0x0000b314 of 0x00010000 bytes
```

The 2026-12-30 normal-image whole-boot high-water is 45,844 bytes of the 64 KiB
budget (`0xB314`); RV64 is 43,160 bytes (`0xA898`). The ML-DSA-65 verify row
itself measures 15,380 B RV32 / 15,704 B RV64 (see
`ALGORITHM_DEMONSTRATION.md` §10.4).

```sh
make -f Makefile.pqfw test
# pqfw layered host tests: 4408 checks, 0 failures
```

The host test injects a tamper source, routes it through the fault handler and
verifies that the RAM MAC key is zeroed, the key slot is retired (the journal
then refuses to operate after a simulated reboot), and a zeroize reset is
requested. A corrupted CFI chain escalates to a CFI fault and still zeroizes;
a failed zeroize walk is not claimed as a zeroize reset and retires no slot.

Honest limit: PMP is exercised on qemu RV32 only (the host simulation has no
MPU and `MpuPolicy::apply()` reports `kUnsupported`). Entries are locked at
boot and cannot be reprogrammed until reset. The guard page is above the stack
in the current memory map, so it catches upward overruns, not a downward stack
underflow into CSP. qemu's PMP is a model, not silicon, and the tamper monitor
is host-tested (qemu has no tamper device).

### Item 12 result - power loss and fault injection: complete (deterministic harness)

Files:

- `include/pqfw/boot/journal_handoff.hpp`, `src/boot/journal_handoff.cpp` -
  reserve -> redundant comparator -> sign -> commit with CFI chaining,
  deterministic crash points and fault-injection hooks.
- `include/pqfw/fault/fi_guards.hpp` - intermediate handoff CFI constants so a
  corrupted chain is rejected before the signer runs.
- `tests/unit/test_boot_handoff.cpp` - crash points, index/reserved bit flips,
  comparison-result flip, CFI corruption and the OTP-floor power-loss matrix.

Command and observed output:

```sh
make -f Makefile.pqfw test
# pqfw layered host tests: 4408 checks, 0 failures
# RESULT: PASS
```

Recorded injected points and observed actions:

| Point | Observed action |
| --- | --- |
| Crash after reserve | Reboot burns the reservation; next signed leaf > issued |
| Crash after compare | Same; nothing signed before the crash |
| Crash after sign | Reboot burns the possibly-signed leaf; next leaf > signed |
| Index bit flip (bit 5) | Redundant copy mismatch, fault latched, signer not called |
| Reserved bit flip (bit 11) | Same |
| Comparison-result flip | Inverted relation copy disagrees, fault latched, never signs |
| CFI step corruption | Token mismatch before the signer, fault latched |
| OTP burn failure (0..2 burns) | Floor monotonic after reboot; reservation never below floor |

The journal's own NVM power-loss matrix (every write/sync point of
reserve/commit, then a fresh journal on the same store) remains in
`tests/unit/test_nvm_journal.cpp`: a torn slot is rejected by CRC/MAC and a
possibly-signed leaf is never reissued.

Honest limit: crash points are deterministic error returns and OTP/NVM
decorator failures, not real power cuts; the fault hooks model bit flips of the
primary/inverted copies, not laser or glitch faults; the journal MAC is the
deterministic test MAC, not PQCore HMAC-SHA-256. The OTP is a memory model, not
an eFuse array.

