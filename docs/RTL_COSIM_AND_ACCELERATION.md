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
