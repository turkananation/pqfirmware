# Hardware integration plan: Stateful Signature Engine and accelerator

Status: **design plan.** Host simulation and build-only FPGA work. No board,
no silicon, no HIL. No FIPS 140-3, CC, EUCC or MISRA compliance is claimed.
Everything marked *(measured)* comes from a source file or a command run in
this session; everything marked *(proposal)* is a design choice of this
document.

Citation conventions: `path:line` source range, `path §N` document section,
*(measured, this host)* for commands run now.

## 0. Source map

| Source | What it establishes |
| --- | --- |
| `pqforge_hal/register_schema.toml` + `include/pqforge_hal_regs.hpp` | The 64 KiB MMIO contract: windows, registers, rings, regions, blocks, constants |
| `pqcore/hw/rtl/pqforge_csr.sv` | The existing CSR register stub and its exact offsets |
| `pqcore/hw/sim/verilator/` | The Verilator harness of the stub |
| `pqcore/docs/planning/HARDWARE_ENABLEMENT.md` | Milestones M1-M7, shared contracts, measured environment |
| `pqcore/docs/HARDWARE_TOOLCHAIN.md` | Tool inventory by layer, install and evidence rules |
| `pqcore/docs/hw/KERNEL_SPEC.md` | Kernel inventory (Keccak, sponge, NTT, SHA-256/512) and interface rules |
| `pqfirmware/docs/FIRMWARE_REQUIREMENTS.md` §3, §8 | SSE block sketch, register names, FPGA/ASIC mapping |
| `pqfirmware/docs/MEMORY_MAP.md` | MMIO window, additive-ABI rule |
| `pqfirmware/docs/RTL_COSIM_AND_ACCELERATION.md` | Items 9-12 contract and recorded results |
| `pqfirmware/docs/ROADMAP.md` | Locked bring-up order, HIL exit criteria, silicon path |
| `pqfirmware/include/pqfw/hal/accelerator.hpp` | Firmware accelerator ABI: descriptors, rings, doorbells, kernel contracts |
| `pqfirmware/rust/pqcore_accel_bridge/` | The C ABI bridge to PQCore's software Keccak |
| `pqcore/crates/platform/pqcore-hw-backend/` | PQCore's `KernelAccelerator` and per-algorithm traits |
| `pqverify/docs/pqtrace.md` | PQVerify trace contract |

## 0.1 Locked decisions (2026-12-23)

The owner approved the hardware-relevant decisions below. They are normative:
later sections describe how the design implements them.

| # | Locked decision | Consequence for this plan | Closes |
| ---: | --- | --- | --- |
| 1 | OTP block floor **and** hardware monotonic counter; effective floor = max; the AON counter is never cleared by a zeroize reset | `STS_FLOOR` reports the max; the counter lives in the secure element (R2-11) and survives every zeroize reset | §9 item 4 |
| 2 | OTP block size is per-parameter-set metadata | New `STS_FLOOR_BLOCK` register (0x0D0) and `floor_block_log2` in the journal header. Crypto-agility resolution: the block belongs to the domain entry | - |
| 3 | All SP 800-208 sets are supported for signing | Node-store DMA and BDS are mandatory; `h=25` is a supported (slow) path in the extended profile and verify-only in the constrained profile | - |
| 4 | Node store uses both media by height | `STS_NODE_MEDIA` bit (on-chip / external) plus `STS_NODE_ADDR/LEN` | `STATEFUL_TREE_STORAGE.md` §9 Q3 |
| 5 | BDS `k = 4` default | `STS_PARAMS` field value 4; retained nodes 11 | §9 item 5 |
| 6 | Journal format is v1 with the expanded layout; no v2 and no migration | `STS_JOURNAL_LEN` still 2048 for two 1 KiB slots; no migration state machine | - |
| 7 | NVM: 4 KiB pages, ≥ 100k erase cycles, atomic page writes, journal region ≥ 64 pages | Journal DMA works in 4 KiB page units; wear-leveling directory is part of the SSE (or its NVM driver) | - |
| 8 | Exhaustion: latch, propose re-key, ceremony approves before further signing | `STS_STATUS.EXHAUSTED` is sticky; `STS_COMMAND` opcode 9 REKEY; `STS_ERROR` reports `EXHAUSTED` | - |
| 9-14 | Root PUF-first with OTP fallback, HKDF-SHA-256 KEK labels, 8 × 64-byte vault slots, derived attestation key, ephemeral session keys, quorum-wrapped custody backup | Key vault geometry and slot binding change; see `KEY_MANAGEMENT.md` §0.1 | KEY_MANAGEMENT §11 Q1-Q6 |
| 15 | The whole SSE register block is approved, including SSE-owned journal DMA, BDS state and opcodes 0x0100-0x0130 | The SSE is the highest-value fault target; FI countermeasures and access control are mandatory, not optional | §9 items 1, 2, 3, 6 |

Consequences that need owner attention are listed in §9.1.

### 0.1.1 Round 2 (2026-12-23)

Entries are numbered `R2-n` to avoid colliding with the first table; decisions
not listed here are recorded in `KEY_MANAGEMENT.md` §0.1.

| Id | Locked decision | Consequence for this plan | Closes |
| ---: | --- | --- | --- |
| R2-1 | Journal arena: one shared physical arena with per-key quotas and wear accounting | The SSE/NVM directory tracks quota and wear per key; no new MMIO is required (firmware policy) | Arena sharing |
| R2-2 | Host NVM model: keep 8 KiB `SimNvm` + page/wear decorator | The H1 model wraps `SimNvm`; the simulator does not grow | - |
| R2-4 | Re-key authorized and provisioned by a PQFoundry custody ceremony | `STS_COMMAND` REKEY completes only with a ceremony-provided key and epoch; the device cannot self-authorize | Re-key ceremony |
| R2-6 | External node store: firmware HAL driver first, SSE DMA later | The SSE node-DMA path moves to a later phase; the HAL driver is phase H1/H2 | - |
| R2-8 | Full SSE FI evaluation (analysis, simulation, then silicon glitch/laser where available) before any production key enters the SSE | A hard gate before production keys; the silicon part is hardware-blocked here | FI evaluation |
| R2-11 | Monotonic counter held by a tamper-resistant secure element; no battery-backed AON counter | The AON domain keeps tamper/OTP only; the SE is an external component with its own bus and failure policy | Counter retention |
| R2-15 | Vault zeroize: one strobe for all slots, then per-slot readback verification; a failed check latches | `STS_ZEROIZE`/`KEY_VAULT_ZEROIZE` semantics include verification and a sticky fault | - |


## 1. The present hardware surface (measured)

### 1.1 The MMIO window

The accelerator window is 64 KiB at `0x3000_0000`, ABI version 1, hardware id
`0x5046` (`register_schema.toml:20-24`; `pqforge_hal_regs.hpp:69-70, 230-231`).
It is divided into six 4 KiB windows:

| Window | Offset | Size | Purpose |
| --- | ---: | ---: | --- |
| CSR | 0x0000 | 0x1000 | Control/status/IRQ/command, then the H2D ring |
| Mailbox | 0x1000 | 0x1000 | FIFOs, 1792-byte payload RAM, D2H ring |
| Instruction | 0x2000 | 0x4000 | 1024 microcode instructions of 16 B |
| Shared I/O | 0x6000 | 0x8000 | Host-visible data; **no secrets** |
| Key vault | 0xE000 | 0x1000 | Write-only key data, index, commit, zeroize |
| Reserved | 0xF000 | 0x1000 | Bring-up scratch/magic, the secure-element register block at 0x008-0x020, and the 2048-byte OTP array at 0x800 |

(`register_schema.toml:30-76`; `pqforge_hal_regs.hpp:67-88`.)

Regions inside windows: H2D ring 64 × 32 B at CSR 0x800; D2H ring 64 × 16 B at
mailbox 0x800; mailbox payload 1792 B at mailbox 0x100; OTP 2048 B at reserved
0x800; secure-element registers SE_STATUS..SE_ERROR at reserved 0x008-0x020
(`register_schema.toml:320-367` for the SE registers, `:401-434` for the rings
and OTP).

### 1.2 Existing CSR registers

| Offset | Register | Access | Notes |
| ---: | --- | --- | --- |
| 0x000 | `CSR_CTRL` | RW | bits START 0, RESET 1, IRQ_ENABLE 2, ZEROIZE 3 |
| 0x004 | `CSR_STATUS` | RO | READY 0, BUSY 1, DONE 2, FAULT 3, KEY_VAULT_LOCKED 4 |
| 0x008 | `CSR_IRQ` | W1C | DONE 0, FAULT 1, MAILBOX 2 |
| 0x00C | `CSR_IRQ_ENABLE` | RW | same bits |
| 0x010 | `CSR_COMMAND` | RW | |
| 0x014 | `CSR_ERROR` | RW | |
| 0x018 | `CSR_SEQUENCE` | RW | |
| 0x01C | `CSR_DESCRIPTOR_ADDR` | RW | |
| 0x020 | `CSR_COMPLETION_ADDR` | RW | |
| 0x024 | `TAMPER_STATUS` | W1C | MESH 0, VOLTAGE 1, CLOCK 2, TEMPERATURE 3, DEBUG 4, SOFTWARE 5 |
| 0x028 | `ZEROIZE_TRIGGER` | WO | magic `0xDEAD55AA` |
| 0x02C | `WATCHDOG_KICK` | WO | alternating `0x5A5AA5A5`/`0xA5A55A5A` |
| 0x030 | `FAULT_INJECT_DIAG` | RW | non-production; unlock magic `0x4649554C` |
| 0x034 | `H2D_HEAD_DOORBELL` | RW | host publishes |
| 0x038 | `H2D_TAIL_DOORBELL` | RW | device publishes |
| 0x0FC | `CSR_VERSION` | RO | `0x50460001` |
| 0x0F8 | `CAPABILITIES` | RO | **bring-up extension not in the schema** (`pqforge_csr.sv:8-10`) |
| 0x800-0xFFF | H2D ring | - | 64 × 32 B |

(`register_schema.toml:82-199`; `pqforge_hal_regs.hpp:100-170, 263-268`;
`pqforge_csr.sv:50-66`.)

Mailbox registers: command 0x000, response 0x004, status 0x008, depth 0x00C,
D2H head 0xC00, tail 0xC04 (`register_schema.toml:201-239`). Key vault: data
0x000 (write-only), index 0x004, commit 0x008, status 0x00C, zeroize 0x010
(`:265-295`).

### 1.3 Existing RTL

`pqforge_csr.sv` implements the CSR window only: a 32-bit word-aligned MMIO
slave with one-cycle read latency, the policy registers above, a tamper latch
and a registered zeroize strobe (`pqforge_csr.sv:1-13, 114-298`). It has **no
datapath, no key storage and no cryptographic logic**
(`pqforge_csr.sv:11-13`). The Verilator harness runs 112 MMIO checks
(`RTL_COSIM_AND_ACCELERATION.md:13-15`). Synthesis of the stub was measured at
649/7680 iCE40 cells and 818/83640 ECP5 LUTs with fmax 264.55 MHz / 231 MHz at
a 48 MHz constraint (`FIRMWARE_REQUIREMENTS.md:336-341`).

### 1.3.1 Firmware bindings that exist

- `hal::IMmio` (`include/pqfw/hal/i_mmio.hpp:15-35`), `MmioDoorbell`,
  `DescriptorRing`, `CompletionRing`, `IrqDelivery` (`hal/accelerator.hpp`).
- `hal::IAccelerator` with `CsrStubAccelerator` and `SoftwareAccelerator`
  (`hal/accelerator.hpp:245-367`).
- `hal::IKernelAccelerator` with `PqcoreSoftwareKernel` and `CsrStubKernel`
  (`hal/accelerator.hpp:268-319`); the Keccak permutation is bridged to PQCore
  through `rust/pqcore_accel_bridge/` (`RTL_COSIM_AND_ACCELERATION.md:145-188`).
- The descriptor ABI: 8 words (32 B) in, 4 words (16 B) out
  (`hal/accelerator.hpp:29-67`; `register_schema.toml:313-332`).

Measured result: the Verilator co-simulation of the CSR window runs in-process
and the firmware test binary reports 4,441 checks, 0 failures
(`RTL_COSIM_AND_ACCELERATION.md:127-131`). Only the 4 KiB CSR window is modeled;
the other windows are rejected as out of range (`:141-143`).

## 2. The Stateful Signature Engine (SSE)

### 2.1 Purpose

The SSE owns the parts of stateful signing that software cannot protect against
itself: the exact monotonic floor, the secret key slots, the journal MAC, the
redundant index comparator, the auth-path cache and the zeroize path. It is
sketched in `FIRMWARE_REQUIREMENTS.md:231-255`:

```text
  MMIO (pqforge_hal register schema)
        |
        v
  +-------------------+     +----------------------+
  | control/status    |<--->| monotonic counter    |<--> OTP / secure element
  | command FIFO      |     +----------------------+
  | index comparator  |<--->| journal DMA engine   |<--> authenticated NVM
  | reservation latch |     +----------------------+
  +---------+---------+     | auth-path cache SRAM |
            |               +----------------------+
            v
  +-------------------+     +----------------------+
  | WOTS/LMS hash    |<--->| key slots (CSP SRAM) |<--> zeroize controller
  | engine (pqcore)   |     +----------------------+
  +-------------------+<---> tamper / FI guards
```

### 2.2 Responsibilities (locked and proposed)

| Function | Requirement source | Hardware or firmware |
| --- | --- | --- |
| Exact monotonic floor | `FIRMWARE_REQUIREMENTS.md:214-229` | Counter in a tamper-resistant secure element *(R2-11)*, max'd with the OTP floor *(locked 1)* |
| OTP block floor fallback | `:214-229` | Hardware OTP + firmware policy; block size per key *(locked 2)* |
| Reserve-before-sign durable ordering | FR-STS-01/02/05 | Hardware write ordering + firmware protocol |
| Redundant, FI-guarded index comparator | `:251-255` | Hardware *(locked 15)* |
| Key slots, no raw pointer escape | FR-KEY-02/03 | Hardware vault, 8 × 64 B *(locked 11)*; firmware handles |
| Journal MAC | FR-STS-03 | Hardware HMAC engine |
| Auth-path cache and BDS state | `:241-247` | Hardware SRAM, SSE-owned *(locked 15)* |
| Zeroize on tamper/reset | FR-KEY-06 | Hardware zeroize controller |
| Journal record policy and recovery | FR-STS-05 | Firmware |
| HSS index vector and exhaustion | FR-STS-10/11 | Firmware, hardware mirrors floor; re-key gated by ceremony *(locked 8)* |

### 2.3 Block interfaces (proposal)

```text
            +---------------------------------------------------------+
 clk/rst -->| SSE                                                     |
 MMIO  <--->|  csr (schema-mapped), irq                                |
 NVM   <--->|  journal_dma master (read/write/erase), node store        |
 OTP   <--->|  floor reader/burner (one-way)                            |
 counter<-->|  monotonic counter (secure element, R2-11)              |
 hash  <--->|  hmac_sha256 + keccak/sha256 kernel ports                 |
 keys  <--->|  key vault port (write-only data, slot index, zeroize)   |
 tamper<---|  tamper sources, zeroize request                         |
            +---------------------------------------------------------+
```

The SSE never exposes secret bytes on MMIO. The firmware can read only
index/floor/generation/status/error and can command operations. This matches
the key-vault rule that `KEY_VAULT_DATA` is write-only
(`register_schema.toml:265-269`; `bsp/sim_host/sim_mmio.cpp:41-44`).

## 3. Register map extension

### 3.1 Rules

1. **Additive only.** No existing offset, window size, ring geometry or block
   size changes. This is the rule already applied to the security registers
   (`MEMORY_MAP.md:48-71`); the schema generator additionally enforces that
   nothing overlaps (`register_schema.toml:10-17`).
2. **New registers occupy reserved words.** Free CSR words today: 0x03C-0x0F4
   (47 words, excluding the non-schema 0x0F8) and 0x100-0x7FC (448 words).
3. **`CSR.VERSION` keeps hardware id 0x5046 and ABI 1** until a deliberate
   major ABI change; consumers built against the old header keep working
   (`MEMORY_MAP.md:64-71`).
4. Regeneration is mandatory: `pqforge_hal/scripts/generate-register-schema.sh`
   then `check-register-schema.sh`, then
   `pqfirmware/scripts/sync-pqforge-hal-regs.sh --check`.

### 3.2 SSE register block (CSR window, ABI 1, additive; approved 2026-12-23)

The names follow the requirement's minimum list `STS_INDEX`, `STS_RESERVED`,
`STS_FLOOR`, `STS_GENERATION`, `STS_STATUS`, `STS_COMMAND`, `STS_ERROR`,
`STS_CACHE_ADDR/LEN`, `STS_ZEROIZE` (`FIRMWARE_REQUIREMENTS.md:251-255`) and
extend it to what an implementer needs.

| Offset | Name | Access | Reset | Purpose |
| ---: | --- | --- | ---: | --- |
| 0x040 | `STS_CONTROL` | RW | 0 | bit0 ENABLE, bit1 IRQ_ENABLE, bit2 AUTO_FLOOR, bit3 FI_GUARD_ENABLE, bits4-31 reserved |
| 0x044 | `STS_STATUS` | RO | 0 | see §3.3 |
| 0x048 | `STS_COMMAND` | WO | 0 | see §3.4 |
| 0x04C | `STS_SEQUENCE` | RW | 0 | echoed in the completion |
| 0x050 | `STS_ERROR` | W1C | 0 | 8-bit code + 8-bit detail, 0 = none |
| 0x054-0x070 | `STS_INDEX0..STS_INDEX7` | RO | 0 | committed index vector, 8 × u32; XMSS uses INDEX0 = low half and INDEX1 = high half of the u64 index; HSS puts level `i` in INDEX`i` (level 0 most significant) |
| 0x074 | `STS_RESERVED_INDEX` | RO | `0xFFFFFFFF` | leaf currently reserved, `0xFFFFFFFF` = none |
| 0x078-0x07C | `STS_FLOOR0..1` | RO | 0 | monotonic floor of the selected domain, u64 |
| 0x080-0x084 | `STS_GENERATION0..1` | RO | 0 | journal generation, u64 |
| 0x088 | `STS_AUTH_LEN` | RO | 0 | current auth-path length |
| 0x08C | `STS_CACHE_ADDR` | RW | 0 | shared-I/O offset for auth-path transfer |
| 0x090 | `STS_CACHE_LEN` | RW | 0 | bytes |
| 0x094 | `STS_KEY_SLOT` | RW | 0 | state key slot (key vault handle) |
| 0x098 | `STS_MAC_KEY_SLOT` | RW | 0 | journal MAC key slot |
| 0x09C-0x0A0 | `STS_EPOCH0..1` | RW | 0 | ceremony epoch, u64 |
| 0x0A4 | `STS_ZEROIZE` | WO | - | magic `0x53545A31` ("STZ1"); one strobe zeroizes all vault slots, then each slot is read back; a failure latches `STS_STATUS.FAULT` *(R2-15)* |
| 0x0A8-0x0AC | `STS_COUNTER0..1` | RO | 0 | mirror of the secure-element monotonic counter, u64 *(R2-11)* |
| 0x0B0 | `STS_JOURNAL_ADDR` | RW | 0 | NVM byte offset of slot A |
| 0x0B4 | `STS_JOURNAL_LEN` | RW | 2048 | bytes (two slots) |
| 0x0B8 | `STS_NODE_ADDR` | RW | 0 | node-store base |
| 0x0BC | `STS_NODE_LEN` | RW | 0 | node-store bytes |
| 0x0C0 | `STS_PARAMS` | RW | 0 | bits7-0 tree height, bits15-8 hash id, bits23-16 levels, bits27-24 BDS k, bits31-28 params id |
| 0x0C4 | `STS_CAPABILITIES` | RO | - | bit0 counter, bit1 HMAC, bit2 cache, bit3 node DMA, bit4 redundant compare, bit5 zeroize, bit6 HSS vector |
| 0x0C8 | `STS_IRQ` | W1C | 0 | DONE 0, ERROR 1, FLOOR 2, FAULT 3 |
| 0x0CC | `STS_IRQ_ENABLE` | RW | 0 | same bits |
| 0x0D0 | `STS_FLOOR_BLOCK` | RW | 0 | OTP floor block of the selected domain, in leaves (power of two); per-domain metadata (crypto-agility resolution) |
| 0x0D4 | `STS_NODE_MEDIA` | RW | 0 | bit0: 0 = on-chip NVM, 1 = external NVM *(locked 4)* |
| 0x0D8 | `STS_WEAR_USED` | RO | 0 | erased pages charged to the selected key (SSE-owned, resolution 7) |
| 0x0DC | `STS_WEAR_QUOTA` | RO | 0 | page quota of the selected key |
| 0x0E0 | `STS_DOMAIN_SELECT` | RW | 0 | security domain id 0-7; refused while a reservation is outstanding (crypto-agility resolution) |
| 0x0E4 | `STS_DOMAIN_STATUS` | RO | 0 | enabled/sealed, SE counter present, current key id, floor block |
| 0x0E8-0x0F4 | reserved | - | - | do not use 0x0F8/0x0FC |

This leaves 0x100-0x7FC free for a future cache data window or an extended
index area. `STS_PARAMS` bits 27-24 carry BDS `k`; the locked default is 4
*(locked 5)*.

### 3.3 `STS_STATUS` bits (proposal)

| Bit | Name | Meaning |
| ---: | --- | --- |
| 0 | READY | engine initialized, key slots bound |
| 1 | BUSY | command in progress |
| 2 | RESERVED | a reservation is outstanding |
| 3 | EXHAUSTED | index space exhausted; sticky, cleared only by an approved REKEY *(locked 8)* |
| 4 | FLOOR_DIRTY | journal ahead of the last OTP/HW floor burn |
| 5 | CACHE_VALID | auth-path cache holds a valid path |
| 6 | MAC_KEY_LOCKED | MAC key slot is active and non-exportable |
| 7 | FAULT | comparator or MAC fault latched; only zeroize clears |
| 8 | ZEROIZED | zeroize completed since reset |
| 9 | REKEY_PENDING | exhaustion latched and a re-key is proposed, awaiting ceremony |

### 3.4 `STS_COMMAND` opcodes (proposal)

| Value | Operation | Inputs | Completion |
| ---: | --- | --- | --- |
| 1 | RESERVE | key slot | INDEX/RESERVED updated after durable write |
| 2 | COMMIT | key slot, auth path in shared I/O | generation incremented |
| 3 | ABORT | key slot | reservation burned |
| 4 | ADVANCE_FLOOR | none | floor advanced to the next block or counter |
| 5 | LOAD_CACHE | address/length | cache filled from NVM |
| 6 | STORE_CACHE | address/length | cache persisted |
| 7 | PROVISION | initial index, OTP floor | both slots initialized (refused if non-blank) |
| 8 | ZEROIZE | - | key slots and cache cleared (same effect as `STS_ZEROIZE`) |
| 9 | REKEY | ceremony approval, new epoch | exhaustion cleared only after the ceremony approves a new key and epoch *(locked 8)* |

A command is accepted only when `READY && !BUSY`, the key slot is active, and
(for RESERVE) no reservation is outstanding. Errors are reported in
`STS_ERROR` and the completion status, never by a silent success.

### 3.5 Schema entries (text to add to `register_schema.toml`, proposal)

```toml
[[registers]]
name = "STS_STATUS"
window = "csr"
offset = 0x044
access = "ro"
description = "Stateful Signature Engine status."
bit_prefix = "STS_STATUS"
bits = { READY = 0, BUSY = 1, RESERVED = 2, EXHAUSTED = 3, FLOOR_DIRTY = 4,
         CACHE_VALID = 5, MAC_KEY_LOCKED = 6, FAULT = 7, ZEROIZED = 8 }
```

Every register gets the same shape; bit names become `kStsStatusReady` etc. in
the generated Rust/C++ (`pqforge_hal_regs.hpp:7`). The `[[blocks]]` entry for
`CsrBlock` must list the new fields in ascending offset order or the generator's
"every byte accounted for" rule fails (`register_schema.toml:11-16, 378-450`).

### 3.6 Key-vault geometry (locked 11)

The locked geometry - 8 hardware vault slots of 64-byte wrapped keys, mirrored
by 8 firmware handles - is a `KEY_VAULT` window change, not part of the SSE
block. `KEY_VAULT_DATA` is a 32-bit register (`register_schema.toml:265-269`),
so one 64-byte key is written as 16 words followed by the commit strobe. The
geometry must be generated from the schema ("one schema-generated geometry"),
so `pqforge_hal` owns the slot count and key size constants and both firmware
and RTL consume them. The old host model (4 slots × 8 words,
`bsp/sim_host/sim_mmio.hpp:43-44`) is pre-lock and must be regenerated.

### 3.7 Why not a new window

A seventh 4 KiB window does not exist: all six windows fill the 64 KiB at
4 KiB granularity (`register_schema.toml:30-76`). A new window would require a
new 4 KiB of address space and would change the window geometry, which rule 1
forbids. The SSE is a CSR-window block.

## 4. Ring, DMA and mailbox data path

### 4.1 Existing transport

- H2D: 64 descriptors × 32 B at CSR 0x800 (`register_schema.toml:338-345`).
  Host writes the head doorbell; device writes the tail.
- D2H: 64 completions × 16 B at mailbox 0x800 (`:347-352`).
- Mailbox: command/response FIFOs plus 1792 B payload (`:201-239, 347-352`).
- Firmware rings are SPSC with a CRC-32C side-band in firmware RAM because the
  ABI slot has no CRC word (`hal/accelerator.hpp:154-156`).
- Doorbell events are generation-tracked in the host model, so a repeated value
  is not a lost event (`bsp/sim_host/sim_mmio.hpp:12-17`).

### 4.2 Descriptor opcodes (approved range, locked 15)

The existing firmware opcodes are 1-4 (NTT/INTT ML-KEM/ML-DSA) and 16-18
(SHA3-256, SHAKE128, SHAKE256) (`hal/accelerator.hpp:31-39`). Keep them; add:

| Range | Opcode | Meaning |
| --- | ---: | --- |
| 0x0100 | STS_RESERVE | reserve through the SSE |
| 0x0101 | STS_COMMIT | commit with auth path |
| 0x0102 | STS_ABORT | burn |
| 0x0103 | STS_FLOOR | advance floor |
| 0x0104 | STS_CACHE_READ | read cached path to shared I/O |
| 0x0105 | STS_CACHE_WRITE | write cached path from shared I/O |
| 0x0106 | STS_NODE_READ | node-store read |
| 0x0107 | STS_NODE_WRITE | node-store write |
| 0x0110 | HMAC_SHA256 | journal MAC (key by handle) |
| 0x0120 | LMS_OTS_CHAIN_BATCH | LMS chain batch |
| 0x0121 | LMS_TREE_HASH_BATCH | LMS tree nodes |
| 0x0122 | XMSS_WOTS_CHAIN_BATCH | WOTS+ chain batch |
| 0x0123 | XMSS_LTREE_BATCH | L-tree compression |
| 0x0124 | XMSS_TREE_HASH_BATCH | XMSS tree nodes |
| 0x0130 | STS_COMPARE_GUARDED | redundant index compare |

The descriptor already has `key_handle`, `input_addr`, `output_addr`,
`input_len`, `output_len` and `reserved`
(`hal/accelerator.hpp:48-60`). For STS ops the input is a small command record
in shared I/O and the output is a status record; no secret crosses shared I/O.

### 4.3 DMA rules

1. The journal DMA engine is the only master that touches the journal slots;
   firmware-issued NVM writes to that region are refused by policy.
2. The engine validates every address against `STS_JOURNAL_ADDR/LEN` and
   `STS_NODE_ADDR/LEN`; a descriptor outside the programmed region completes
   with an error and no write.
3. Device-supplied lengths are never trusted by firmware: `copy_from_shared`
   validates against both the destination span and the window size
   (`hal/accelerator.hpp:369-374`).
4. The MAC key is referenced by slot handle only; the descriptor's
   `key_handle` is resolved inside the vault (`hal/accelerator.hpp:48-60`).
5. Completions are posted for every command, including failures, with the
   sequence number; a ring slot is consumed exactly once.

## 5. Accelerator datapath

### 5.1 Kernels

From `pqcore/docs/hw/KERNEL_SPEC.md:7-20`:

| Kernel | Input | Output | Bounds |
| --- | --- | --- | --- |
| Keccak-f[1600] | 25 × u64 | 25 × u64 | 24 rounds, fixed |
| Sponge absorb/squeeze | rate ≤ 200 B | rate ≤ 200 B | rate multiple of 8 |
| NTT forward / inverse | N residues < q | N residues < q | N power of two, q prime |
| Pointwise multiply | two coefficient slices | product | equal lengths |
| SHA-256 compression | 64 B block + state | 8-word state | 64 rounds |
| SHA-512 compression | 128 B block + state | 8-word state | 80 rounds |

LMS/XMSS need SHA-256 or SHAKE256 for their hash functions
(`LMS_XMSS.md:197-233`), so Keccak and SHA-256 are the first datapaths. The NTT
serves ML-KEM/ML-DSA, not the hash-based sets.

### 5.2 How each consumer binds

| Consumer | Binding | File |
| --- | --- | --- |
| Firmware app | `hal::IAccelerator::submit` over rings; `IKernelAccelerator` for kernels | `include/pqfw/hal/accelerator.hpp:245-367` |
| Firmware HAL | `hal::IMmio`, `MmioDoorbell`, descriptor codecs, bounded shared copies | `include/pqfw/hal/{i_mmio,accelerator}.hpp` |
| Firmware ABI | Offsets aliased from the vendored generated header, never retyped | `include/pqfw/abi/pqforge_hal_regs.hpp:1-68` |
| PQCore | `pqcore_hw_backend::KernelAccelerator` + per-algorithm traits (`KeccakAccelerator`, `LmsAccelerator`, `XmssAccelerator`, ...); `KernelRepresentation::Plain` only | `pqcore/crates/platform/pqcore-hw-backend/src/lib.rs` and `lms.rs`, `xmss.rs`, `keccak.rs` |
| PQCore ↔ firmware | C ABI bridge for the software Keccak today | `pqfirmware/rust/pqcore_accel_bridge/` |
| PQVerify | 39-byte `TraceRecord {stage u16, sequence u32, kind u8, digest[32]}` compared as binary; JSONL is presentation only | `pqverify/docs/pqtrace.md:73-93` |

The rule from `LMS_XMSS.md:456-459` applies to every backend: the contract is
bit-identical output, not approximate equality. A backend that cannot reproduce
the portable bytes reports `Unsupported`.

## 6. Clock, reset and power domains (proposal)

| Domain | Contents | Clock | Reset | Power |
| --- | --- | --- | --- | --- |
| PD_AON | OTP array, tamper detectors, always-on timer | 32 kHz or backup | POR only | always-on |
| PD_CORE | CPU, SRAM, FIPS FSM, SSE control | system clock | POR, warm, zeroize, watchdog | switchable |
| PD_CRYPTO | Keccak, SHA-256/512, NTT, HMAC | system or crypto clock | POR, zeroize (not warm) | separately gateable |
| PD_IO | NVM controller + journal DMA, UART/SPI, mailbox, secure-element bus | bus clock | POR, warm | switchable |

The monotonic counter is no longer an AON-domain register: a tamper-resistant
secure element holds it *(locked R2-11)*. The SE is an external part on the
PD_IO SPI bus (resolution 4), with its own power and retention.

Rules:

1. The monotonic counter is never reset by a zeroize reset *(locked 1)*;
   otherwise a tamper response would roll the floor back, which is exactly the
   attack (`LMS_XMSS.md` §8.3). The secure element owns its retention; a
   zeroize reset must not issue a counter-clear command to it.
2. A zeroize reset clears the key vault, the auth-path cache and the CSP SRAM,
   and latches `ZEROIZED`; a warm reset does not clear the counter.
3. CDC: OTP data and the secure-element bus cross into PD_CORE through
   synchronizers in the target wrapper. The requirement already places
   clock/reset generation in a wrapper with a CDC boundary, not in the core RTL
   (`FIRMWARE_REQUIREMENTS.md:359-361`).
4. Power gating PD_CRYPTO must not lose key state; keys live in PD_CORE/vault,
   never in a gated domain.

## 7. Bring-up order and tools on this host

The locked order is host simulation → Verilator co-simulation → FPGA
(`ROADMAP.md:24`), and FPGA → SKY130 MPW → SKY90-FD (`ROADMAP.md:30`).

### 7.1 What is available here (measured, this host)

| Tool | Version | Present |
| --- | --- | --- |
| Verilator | 5.020 | yes |
| Yosys | 0.33 | yes |
| nextpnr-ice40 / nextpnr-ecp5 | 0.6 (per PQCore measurement) | yes |
| iverilog / GTKWave | 12.0 / present | yes |
| qemu-system-riscv32/riscv64/arm | 8.2.2 | yes |
| qemu-aarch64 / qemu-s390x | 8.2.2 | yes |
| riscv64-unknown-elf-g++ | 13.2.0 | yes |
| arm-none-eabi-g++ | 13.2.1 | yes |
| aarch64-linux-gnu-g++ / s390x-linux-gnu-g++ | 13.3.0 | yes |
| Rust / Cargo | 1.100.0 | yes |
| openfpgaloader | - | **no** |
| FPGA board | - | **none** |
| SKY130 PDK, OpenROAD/OpenLane | - | **no** |

Note: the workspace-root `TOOLS.md` (audit 2026-12-22, at
`Projects/Rust/TOOLS.md`) still lists verilator, yosys, nextpnr and iverilog
under "still needed"; a direct `command -v` check today finds them installed.
The document lags the host; the measured table above is what this plan relies
on.

### 7.2 Stage gates

| Stage | Entry | Evidence produced | Exit criterion | Not proven |
| --- | --- | --- | --- | --- |
| S0 host simulation | now | C++ unit tests over `SimMmio`, `SimNvm`, `SimOtp` | all tests pass with ASan/UBSan | anything about RTL |
| S1 Verilator co-simulation | schema + RTL stub | MMIO trace, PQVerify trace comparison | golden vs observed trace match, no mismatch | timing, analog |
| S2 FPGA bitstream | S1 stable | synthesis, PnR, timing and resource report | timing closes on the chosen device | a board run |
| S3 FPGA HIL | board + programmer | 72 h continuous AND 100,000 vectors | both conditions (`ROADMAP.md:26`) | silicon |
| S4 SKY130 MPW | S3 + PDK + OpenROAD | GDS, DRC/LVS clean, STA at PVT | tapeout signoff (`ROADMAP.md:190-204`) | production |
| S5 SKY90-FD | S4 results | production transition decision | owner decision | - |

The current position is S0 with a CSR-window S1 already demonstrated for the
register stub (`RTL_COSIM_AND_ACCELERATION.md:106-143`).

## 8. Phase plan with acceptance criteria

Each phase maps to the firmware roadmap phases (`ROADMAP.md:44-204`) and the
PQCore hardware milestones (`HARDWARE_ENABLEMENT.md:121-129`).

| Phase | Work | Acceptance criteria | Blocked by |
| --- | --- | --- | --- |
| H0 Schema + model | Add SSE registers to `register_schema.toml`; regenerate; implement in `SimMmio`; sync header | `check-register-schema.sh` passes; `check-abi` passes; host tests cover access policy (RO/W1C/WO magic) | none |
| H1 SSE behavioural model | Firmware-side SSE model with redundant comparator, journal DMA over a page/wear decorator on the 8 KiB `SimNvm` *(R2-2)*, shared arena with per-key quotas *(R2-1)*, OTP floor + secure-element counter model *(R2-11)*, key-slot binding, vault zeroize readback *(R2-15)*, re-key latch, firmware-HAL node store driver *(R2-6)* | Every power-loss point and FI point from `RTL_COSIM_AND_ACCELERATION.md:256-268` passes; no index reuse; `kRollback` on floor ahead; exhaustion latches and REKEY is refused without a custody ceremony; wear arithmetic for both arena profiles recorded | H0 |
| H2 SSE RTL | CSR + comparator + counter interface + zeroize + FI countermeasures in SystemVerilog; Verilator harness | PQVerify checkpoint traces match golden for every register sequence; comparator fault injection latches, never signs; access control on every register is checked; FI analysis and simulation evidence recorded (silicon evaluation is a later, hardware-blocked gate *(R2-8)*) | H1 |
| H3 Keccak datapath | Keccak-f[1600] + sponge RTL | Bit-exact against `pqcore-hash` golden vectors (`KERNEL_SPEC.md:43-52`) | H2 |
| H4 SHA-256 + NTT | SHA-256 compression, NTT/INTT | Bit-exact against PQCore portable kernels; ML-KEM/ML-DSA differential tests | H3 |
| H5 FPGA build | iCE40 and ECP5 bitstreams | Timing closes; resource report recorded; bitstream reproducible | H4 |
| H6 FPGA HIL | Board run | 72 h AND 100,000 vectors; no protocol timeout or framing desync; logs retained | Board, openfpgaloader |
| H7 ASIC | SKY130 flow config; OpenROAD PnR when PDK available | DRC/LVS/ERC clean; STA at PVT; gate-level SDF matches golden | PDK, tools, RAM |

## 9. Locked decisions and new consequences

All six items this plan previously asked the owner to approve are now locked
(2026-12-23):

| Item | Locked outcome |
| --- | --- |
| SSE register block at 0x040-0x0E4 (0x0E8-0x0F4 reserved), additive within ABI 1 | Approved *(locked 15)* |
| Journal DMA as a bus master owned by the SSE | Approved *(locked 15)* |
| BDS state owned by the SSE, node store behind the DMA engine | Approved *(locked 15)* |
| Monotonic counter held by a secure element, never cleared by zeroize reset | Approved *(locked 1, R2-11)* |
| BDS default | `k = 4` *(locked 5)* |
| Descriptor opcode range 0x0100-0x0130 | Approved *(locked 15)* |

### 9.1 New consequences that need owner attention

Round-2 decisions resolved four of the six items below (FI evaluation, arena
sharing, re-key ceremony, counter retention). What remains:

1. **Attack surface.** The SSE owns DMA, key slots, the MAC, BDS state, the
   counter interface and the comparator. A fault in any of them is a
   signing-key fault. Full FI evaluation is now a locked gate *(R2-8)*:
   analysis, simulation, then silicon glitch/laser where available. The
   silicon part cannot run on this host, so production keys remain blocked
   until it does. The redundancy budget (area) and access-control matrix are
   still not defined.
2. **DMA privilege.** A bus-mastering SSE can read/write the journal region by
   design, but its descriptors must be range-checked so a compromised firmware
   ring cannot point it at the key vault or the boot image. The address check
   belongs in hardware, not firmware. Round 2 defers node-store DMA *(R2-6)*,
   which reduces the near-term surface.
3. **External node store bus.** The HAL driver comes first *(R2-6)*, so the bus
   choice (SPI/QSPI/other) and the controller are still open, now owned by the
   firmware HAL.
4. **Secure-element interface.** Locked R2-11 introduces an external
   tamper-resistant secure element for the counter, and resolution 4 fixes SPI
   with HMAC mutual authentication under a device-unique OTP key. Still open:
   the actual part (procurement, owner sign-off), the failure policy details,
   per-reservation latency, the SE's own wear limit and whether it is attested.
5. **Vault zeroize verification.** R2-15 requires per-slot readback after one
   strobe; the host model must implement the verification and the sticky fault,
   and the hardware must expose it.


## 10. Proposed resolutions (needs owner sign-off)

These proposals close the remaining technical questions from round 2. They are
**not** locked decisions.

### 10.1 Secure-element interface (external interface)

The SE holds the monotonic counter *(R2-11)*. Engineering resolution 4 fixes the
default design; **no part is purchased yet**, so the SPI choice and the
authentication scheme are marked **owner sign-off required** (procurement).

- **Bus:** SPI on the PD_IO domain, with a dedicated chip-select. The exact
  part is not chosen.
- **Authentication:** mutual authentication with a device-unique **symmetric**
  key provisioned in OTP, using an HMAC challenge-response - not a certificate.
  Every response is MACed over `value || session nonce`, so a fake SE cannot
  replay a lower counter.
- **Command set:** `AUTH_INIT`, `AUTH_FINISH`,
  `COUNTER_READ(domain)`, `COUNTER_ADVANCE_TO(domain, value)`, `SE_ATTEST`
  (optional), `SE_STATUS`. The domain parameter is required by the
  crypto-agility resolution (one counter range per domain). No reset, no
  decrement. Details are in `KEY_MANAGEMENT.md` §12.7.
- **Per-domain counters:** the SE must keep a counter per active domain (or at
  least a monotonic per-domain range). A single global counter shared by
  domains is insufficient, because advancing one domain would raise another's
  floor. If the purchased part has only one counter, that is a design
  limitation to record before procurement.
- **Failure policy:** any timeout, CRC or MAC error fails closed - no signing,
  latch, and the OTP floor remains only a backstop. The SE is never optional
  once a key is in service.
- **Plausibility:** `ADVANCE_TO` refuses a target more than a configured window
  ahead of the journal, so a faulty SE cannot silently burn the whole tree.
- **Latency:** one transaction per reservation; this is on the signing critical
  path and must be measured.
- **STS binding:** `STS_COUNTER0/1` mirror the SE value read at boot and after
  each advance; firmware never caches it across operations.

### 10.2 Vault zeroize register protocol

Proposal: add `KEY_VAULT_ZEROIZE_STATUS` at key-vault offset `0x014`
(`KeyVaultBlock` has 4,076 reserved bytes, so nothing moves).

| Bits | Field | Meaning |
| ---: | --- | --- |
| 0-7 | `SLOT_EMPTY[8]` | per-slot verification passed |
| 8 | `ZEROIZE_DONE` | all present slots verified empty |
| 9 | `VERIFY_FAILED` | sticky; blocks every key use until reset |
| 10 | `BUSY` | zeroize in progress |
| 16-23 | `SLOT_PRESENT[8]` | which slots held a key |

Protocol: write `KEY_VAULT_ZEROIZE = 1`, poll `BUSY`, require every present slot
to be `SLOT_EMPTY` and `ZEROIZE_DONE` set. A slot is empty when all 64 bytes
read `0x00`, the commit flag is clear and the slot state is Invalid - the
hardware performs that readback; firmware sees only the bitmap. On
`VERIFY_FAILED`, firmware requests a zeroize reset and retires nothing.
Full text: `KEY_MANAGEMENT.md` §12.3.

### 10.3 Wear accounting and quotas

Resolution 7: the **SSE owns the arena and the quota counters**; firmware only
reads and reports them. The counters are exposed as `STS_WEAR_USED` and
`STS_WEAR_QUOTA` for the selected key slot (0x0D8/0x0DC above). Two arena
profiles exist: **constrained** 256 pages (1 MiB) with split boot 8, attestation
4, four signing keys 48 each, spare 52; and **extended** 1,280 pages (5 MiB) =
the constrained base plus 1,024 pages for one h=25 key. The extended profile is
recommended as the product default when h=25 signing is required. The quota
arithmetic is in `STATEFUL_TREE_STORAGE.md` §10.1.

### 10.4 OTP budget at provisioning

OTP is allocated **per security domain**, never per key (crypto-agility
resolution, 2026-12-23). The layout is root/helper 512 B, a domain-floor table
of 8 × 64 B = 512 B and a 1,024-byte reserved pool. A domain entry is a 16-byte
header (version, id, block, flags, SE counter base/count) plus a 384-bit floor.
Four domains use 256 B of the table, eight use 512 B, and the pool's 1,016
payload bytes can host 15 more entries (23 domains); its first two words are
the claim/enable bitmaps. One `otp_map` module owns the allocation (resolution
8). `STS_FLOOR_BLOCK` and `STS_DOMAIN_SELECT` expose the selected domain's
values. Details: `STATEFUL_TREE_STORAGE.md` §10.2, §11.

## 11. Engineering resolutions (2026-12-23, owner may override)

| # | Resolution | Consequence here |
| ---: | --- | --- |
| 1 | Attestation key `h = 10`, 1024 leaves, 32 KiB tree, one page per 10,000 signatures of quota | Attestation fits one on-chip tree; quota 4 pages |
| 2 | Constrained arena 256 pages (1 MiB); U=3; split boot 8, attestation 4, signing 48 × 4, spare 52 | The arena directory and wear counters are sized for 256 pages in the constrained profile (1,280 in the extended) |
| 3 | Constrained profile: `h ≤ 20` signing, `h = 25` verify-only; extended profile (1,280 pages): all sets signing | The accelerator verifies h=25 either way; the extended profile commits h=25 signing state |
| 4 | Secure element: SPI, mutual auth with a device-unique symmetric OTP key, HMAC challenge-response (not certificate-based); **owner sign-off required** (procurement) | §10.1 updated; the part is still unpurchased |
| 5 | X25519 in the firmware transport layer, vetted audited implementation with its own CT evidence, outside the FIPS boundary; **owner sign-off required** for the exact implementation | The accelerator/HAL does not host X25519; no new PQCore primitive |
| 6 | PUF `R`/`B` measured per device at provisioning and stored in OTP | The SE/PUF driver reads the parameters; no fixed default |
| 7 | Wear counters in the SSE; firmware reads and reports | `STS_WEAR_USED`/`STS_WEAR_QUOTA` added at 0x0D8/0x0DC |
| 8 | One `otp_map` module owns the OTP allocation; PQFoundry provisions it; terminal exhausted record kept for audit, secrets erased | §10.4 updated |
| 9 | At most seven OTP-floored stateful keys (superseded by the crypto-agility resolution: OTP is per domain, unlimited keys per domain) | §10.4 updated |
| 10 | BDS charging `U = 3` for every quota calculation | Constrained wear is `25.6M / 3 = 8.53M` signatures; extended `128M / 3 = 42.67M` |
| F1 | Two arena profiles: constrained 256 pages, extended 1,280 pages (1,024 for one h=25 key + base) | Extended is 5 MiB of flash; constrained is 1 MiB. Extended recommended as product default when h=25 signing is required |
| F2 | OTP floored-key cap raised to seven - then superseded by per-domain OTP | The eighth-key problem disappears: keys consume no OTP |
| F3 | OTP per security domain (boot, attestation, signing, recovery, reserved) | One floor and one SE counter range per domain; 512 B floor table, 1,024 B pool |
| F4 | Re-key stays in the domain; no OTP allocation | The extended-profile re-key reuses the signing domain floor |
| F5 | Algorithm agility in metadata, not hardware | Journal ids, vault blob reuse, PQCore registry as truth; a new algorithm needs no OTP/register change |
| F6 | `STS_DOMAIN_SELECT`/`STS_DOMAIN_STATUS` replace per-key floors | `STS_FLOOR` shows the selected domain; fail closed on mismatch |

What still needs owner sign-off: the SE part (procurement), the exact X25519
implementation, the PUF measurement procedure, and the custody operational
details.

## 12. Non-claims

No hardware has been tested. The Verilator evidence covers the CSR register
stub only, in-process, with no datapath (`RTL_COSIM_AND_ACCELERATION.md:141-143`).
The FPGA numbers are build-only. There is no board, no HIL run, no silicon, no
PDK on this host. No timing, power, side-channel, fault-resistance, FIPS, CC,
EUCC or MISRA claim is made. The SSE register offsets after 0x038 are
owner-approved design (2026-12-23), plus the wear registers required by
resolution 7, but they are not yet in the schema, not implemented, and not
silicon; every other register offset comes from the schema.

## Hardware path for the production root (software path done, hardware blocked)

The firmware software path (`PufSim`, `SecureElementSim`, `OtpMap`,
`boot::Provisioning`) is host-tested; no hardware is attached. The production
path needs, in order:

1. **PUF characterization** - repeat reconstruction across power cycles,
   temperature and voltage; measure the bit-error rate `p̂`; pass criteria and
   the `R`/`B` selection are in `docs/HIL_PLAN.md` section 4.4. `R`, `B`, the
   threshold and `p̂` are provisioning metadata in OTP, never defaults.
2. **OTP provisioning by PQFoundry** - the burn ceremony writes the PUF helper
   data (or the OTP fallback root), the domain-floor entries, the lifecycle and
   debug lock and the trust-anchor digest, each in a region of `boot::OtpMap`.
   The firmware never burns the production root itself; it verifies the result.
3. **Secure-element procurement** - per-domain monotonic counters, mutual
   HMAC authentication with an OTP-provisioned device key, SPI, no reset and no
   decrement. `hal::ISecureElement`/`hal::ISeMac` is the firmware contract; the
   part is not selected.
4. **Provisioning ceremony** - image check first, then PUF/OTP root, then the
   device-side derivation into the vault, then the public export and audit
   record; 3-of-5 custodians sign the record.
5. **Trust-anchor reissue** - every multi-level HSS anchor is retired and
   reissued after the PQCore HSS P0 remediation (`READINESS_PLAN.md` item 1).
6. **Silicon re-verification** - PUF stability, OTP one-way boundaries, SE
   monotonicity/authentication/latch/endurance, vault zeroize with per-slot
   read-back, provisioning resume after power loss, no secret in any export,
   and the whole-boot stack high-water.

No hardware, FIPS, CC, EUCC or MISRA claim is made anywhere in this path.
