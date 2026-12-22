# Hardware evidence matrix

Status: **no hardware evidence exists.** Nothing in this table has been
executed. The rows record what is blocked, why, and what would unblock it.
No Verilator, FPGA, silicon, HIL, or timing result is claimed anywhere in this
repository.

Evidence that does exist is host-only and functional: the layered host test
suite, the ASan/UBSan run, the freestanding host ELF, the linker/no-heap/stack
checks, the ABI-sync checks, and the MISRA-oriented baseline (which is not a
compliance result).

| Evidence item | Status | Reason it is blocked | What would unblock it |
| --- | --- | --- | --- |
| Verilator co-simulation of the register map | **Blocked** | No RTL exists. `pqforge_hal/register_schema.toml` generates Rust constants and the C++ header only; neither repository contains a Verilog/SystemVerilog model. Verilator 5.x is installed on the host, but it needs RTL to elaborate. | A register-map RTL model (or the accelerator RTL) plus a cocotb/DPI harness; then rerun the same protocol frames against the model. |
| Golden-trace comparison with `pqverify` | **Blocked** | Depends on the Verilator model above; no cycle-accurate trace can be produced without RTL. | The Verilator model plus the golden vectors from `pqverify`. |
| FPGA prototype (Kintex-7) | **Blocked** | No FPGA board, bitstream, or Xilinx toolchain is available in this environment. | Board and vendor toolchain, a synthesized design, and the bring-up checklist. |
| SKY130 Caravel silicon bring-up | **Blocked** | No fabricated SKY130 prototype exists; the project is pre-tapeout. | A fabricated MPW die, a Caravel board, and lab equipment. |
| HIL regression (72 h AND 100,000 vectors) | **Blocked, not run** | Requires FPGA or silicon. Roadmap decision 8 requires both the continuous duration and the vector count; neither has been attempted. | The FPGA prototype above, then a 72-hour run with >= 100,000 retained vectors. |
| Power-loss / torn-write campaign on hardware | **Blocked** | Requires controllable hardware power cycling; the host NVM model cannot reproduce it faithfully. | FPGA or silicon plus a programmable power supply and the campaign script. |
| Entropy source characterization (SP 800-90B) | **Out of scope here** | Policy and evidence belong to `pqcore-entropy`; firmware only drives the bus behind `hal::IEntropy`. | The `pqcore-entropy` evidence package and the physical source. |
| Constant-time verification on target | **Blocked** | Needs a target binary and a memory-taint toolchain; host review exists but no target disassembly. | Target build plus a constant-time analysis (e.g. ctgrind-style) on that exact binary. |

## What is proven instead

- Functional host simulation of the MMIO register window, rings, protocol
  codec, FIPS lifecycle, boot header/anti-rollback, and fault paths.
- Compile-time layout assertions against the tagged `pqforge_hal` `v0.2.0`
  header.
- Static stack-budget approximation (worst path 1024 bytes against the 64 KiB
  budget), no-heap symbol scan, and layered-include enforcement.

These are host checks. They say nothing about timing, area, power, side
channels, or silicon behaviour.
