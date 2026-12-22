# Firmware requirements and stateful-signature storage

Status: design. Host simulation only. No hardware has been tested, and no
MISRA, FIPS, CC or EUCC compliance is claimed.

This document is the working requirements list for PQFirmware and the design
record for LMS/XMSS/HSS state and tree storage. The layered architecture is in
`ARCHITECTURE.md`, the boot and simulation detail in `BOOT_AND_SIMULATION.md`,
and the hardware-blocked matrix in `HARDWARE_EVIDENCE.md`.

## 1. Scope and vocabulary

- **CSP**: critical security parameter (secret keys, seeds, PRF keys, state MAC
  keys, DRBG state).
- **State**: the monotonically increasing leaf index of a stateful signature
  scheme plus any cached tree material. Reusing a leaf index destroys the
  scheme's security; the state is as sensitive as the secret key.
- **Journal**: the authenticated, crash-safe record of the reserved index and
  cached tree state.
- **Floor**: a lower bound on the index that cannot be rolled back.

## 2. Functional requirements

Each requirement is testable. "Evidence" names the intended proof, not a
current claim.

### 2.1 Boot and trust

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-BOOT-01 | The chain is strictly BootROM -> Stage1 -> Stage2 -> Application; no stage may skip or regress. | `BootChain` unit tests |
| FR-BOOT-02 | Each stage verifies the next image before transfer: magic, version, SVN, SKU, size, signature algorithm, CRC-32C, SHA3-256 payload hash and signature. | `test_boot.cpp` image-verifier paths |
| FR-BOOT-03 | The signature is verified over the header prefix and payload; LMS/HSS stage the prefix because they have no context parameter. | `test_pqcore_binding.cpp` |
| FR-BOOT-04 | A verification failure never hands off; it latches the error state. | fault-injection tests |
| FR-BOOT-05 | The image SVN is checked against the anti-rollback floor before use. | `AntiRollback` tests |
| FR-BOOT-06 | Measurements are recorded in the measurement log for attestation. | `MeasurementLog` tests |
| FR-BOOT-07 | If the PQCore engine table is null or incomplete, boot fails closed. | `test_pqcore_binding_fail_closed` |
| FR-BOOT-08 | Recovery images are verified with the same rules; there is no unsigned recovery path. | planned |

### 2.2 Module and FIPS lifecycle

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-FIPS-01 | PowerOn -> EarlyHwInit -> IntegrityCheck -> PreOpSelfTests -> Operational is the only path to services. | FSM tests |
| FR-FIPS-02 | Integrity check and self-tests run before any cryptographic service. | lifecycle tests |
| FR-FIPS-03 | A failure latches, zeroizes CSPs and requires a reset; no retry in place. | error-latch tests |
| FR-FIPS-04 | Services return the one-byte indicator (0 approved, 1 non-approved) from the module, never overridden by firmware. | provider tests |
| FR-FIPS-05 | The boundary is `pqcore-module`; firmware does not re-implement its checks. | approved-set check |
| FR-FIPS-06 | Self-test results are recorded per test id and boot requirement. | `SelfTestSchedule` tests |

### 2.3 Entropy and DRBG

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-ENT-01 | All entropy goes through `pqcore-entropy`; firmware implements only the bus driver. | `hal::IEntropy` |
| FR-ENT-02 | Health tests (RCT/APT) run before conditioning; failures are fatal to the DRBG. | entropy tests |
| FR-ENT-03 | The DRBG is instantiated and reseeded through the module boundary only. | lifecycle tests |
| FR-ENT-04 | A reseed failure latches the error state. | fault injection |
| FR-ENT-05 | Entropy source identity is declared, including class (hardware TRNG, hybrid, OS). | `pqcore_module_declare_entropy_source` |
| FR-ENT-06 | No CSP-derived randomness is used for key generation. | review |

### 2.4 Keys and CSP handling

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-KEY-01 | CSPs live only in the CSP linker region or a heap-free secret type, never general RAM/stack. | linker script + review |
| FR-KEY-02 | Key slots are typed, generation-checked handles; no raw pointer escapes. | key-slot tests |
| FR-KEY-03 | Every CSP buffer is zeroized on release, on error and on reset (volatile-write loop). | zeroize tests |
| FR-KEY-04 | Key material is never logged; traces carry public digests only. | review |
| FR-KEY-05 | Device-root keys come from OTP/PUF, are non-exportable, and wrap lower keys. | planned |
| FR-KEY-06 | A tamper event triggers immediate zeroization and reset. | tamper tests |

### 2.5 Stateful signatures (LMS/XMSS/HSS)

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-STS-01 | An index is reserved durably **before** it is used to sign. | journal tests |
| FR-STS-02 | The index never decrements or repeats, across commit, abort, crash and rollback. | power-loss matrix |
| FR-STS-03 | The journal is authenticated (HMAC) and bound to this device. | MAC tests |
| FR-STS-04 | A replayed or rolled-back journal is rejected by the floor check. | rollback tests |
| FR-STS-05 | A crash at any commit point recovers deterministically; an unused reservation is burned, never reused. | fault injection at CP0-CP9 |
| FR-STS-06 | Signing requires a `ReservationToken` (typestate), not a bare index. | API tests |
| FR-STS-07 | The authentication path is cached and persisted atomically with the index where the parameter set allows it. | cache tests |
| FR-STS-08 | Tree traversal is constant-time with respect to secret seeds. | CT evidence in pqcore |
| FR-STS-09 | The journal and cache fit the CSP/NVM budget for every supported parameter set. | size budget |
| FR-STS-10 | State is per key, not per device, when more than one stateful key exists. | planned |
| FR-STS-11 | Exhaustion is detected before the last leaf and reported as a terminal state. | planned |
| FR-STS-12 | The ATE provisioning path burns the initial state before the device is released. | planned |

### 2.6 Update, rollback and lifecycle

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-UPD-01 | A/B images; an update never overwrites the running image. | planned |
| FR-UPD-02 | SVN is monotonic and enforced by boot. | anti-rollback tests |
| FR-UPD-03 | A failed update leaves the previous image bootable. | planned |
| FR-LC-01 | Lifecycle states (manufacturing, provisioned, operational, RMA, end-of-life) are enforced. | planned |
| FR-LC-02 | Debug access is fused off before operational release. | planned |
| FR-LC-03 | Production fault injection is locked out. | MMIO tests |

### 2.7 Fault, transport and observability

| Id | Requirement | Evidence |
| --- | --- | --- |
| FR-FLT-01 | Each fault class has a defined response: latch, zeroize, reset, or continue. | fault tests |
| FR-FLT-02 | CFI guards protect dispatch, latch and zeroize paths. | fault tests |
| FR-FLT-03 | A stack canary and MPU policy protect the stack/CSP regions. | stack tests |
| FR-IO-01 | Untrusted lengths and offsets are checked before every access. | protocol tests |
| FR-IO-02 | MMIO access is volatile and confined to `Reg32`/`Reg8`. | `reg_accessor.hpp` |
| FR-IO-03 | The command router validates before dispatch. | protocol tests |
| FR-OBS-01 | A bounded trace ring records public events (boot stage, service id, digest), never secrets. | planned |
| FR-OBS-02 | Trace records use the PQVerify trace contract for comparison. | pqverify `pqverify-trace` |
| FR-OBS-03 | The watchdog is kicked only in the main loop, windowed, never in a fault handler. | MMIO tests |

## 3. LMS/XMSS/HSS state and tree storage

### 3.1 Why this is the hard part

A stateful hash-based signature is one-time per leaf. Signing twice with the
same leaf reveals enough to forge. The index is therefore a CSP: it must be
durable, monotonic, authenticated and unreplayable, even across power loss,
NVM rollback and fault injection. The tree material is merely expensive; the
index is the security-critical part.

### 3.2 Storage tiers

| Tier | Contents | Lifetime | Why |
| --- | --- | --- | --- |
| OTP/eFuse | device root key (or PUF helper), initial index floor, lifecycle, SVN | permanent | cannot be rewritten by malware |
| Secure NVM | authenticated journal (index, reserved, auth path, generation) | per signature | crash-safe, wear-limited |
| CSP SRAM | hot secret seeds, PRF keys, MAC key, DRBG state | per boot | zeroized on reset/tamper |
| External bulk NVM | full tree nodes for large heights | long-lived | too large for on-chip RAM |
| ATE/host | provisioning records, public keys | manufacturing | not on the device |

### 3.3 Size arithmetic (n = 32 bytes unless noted)

A complete XMSS tree at height `h` is `2^h * n` bytes; the authentication path
is `h * n` bytes.

| Parameter set | Tree bytes | Auth path |
| --- | ---: | ---: |
| XMSS-SHA2_10_256 (h=10) | 32 KiB | 320 B |
| XMSS-SHA2_16_256 (h=16) | 2 MiB | 512 B |
| XMSS-SHA2_20_256 (h=20) | 32 MiB | 640 B |
| XMSS-SHAKE_20 (n=16) | 16 MiB | 320 B |
| LMS h=5 | 1 KiB | 160 B |
| LMS h=10 | 32 KiB | 320 B |
| LMS h=15 | 1 MiB | 480 B |
| LMS h=20 | 32 MiB | 640 B |
| LMS h=25 | 1 GiB | 800 B |
| HSS, 5 levels of h=20 | 160 MiB | 3,200 B |

An HSS signature carries one LMS signature per level plus the intermediate
public keys, so both the index tuple `(l1, ..., ln)` and the per-level auth
paths must be persisted together.

### 3.3 Traversal strategies

| Strategy | SRAM | Per-signature work | Use when |
| --- | --- | --- | --- |
| Full tree cache | `2^h * n` (in NVM, not SRAM) | one leaf WOTS chain | h <= 10 (32 KiB), trees fit a flash page range |
| Auth-path cache + one subtree recompute | `h*n` plus one treehash stack | recompute the changed subtree | h <= 16 with a warm cache |
| BDS traversal (classic) | `O(h*n)` (typically 2-4 KiB) | amortized treehash | h = 20, on-chip only |
| BDS with external node store | `O(h*n)` SRAM + authenticated flash | low CPU | h = 20, flash available |
| Naive treehash | `O(h*n)` | `O(2^h)` hashes per signature | never for h=20 (32 MiB rehashed each time) |

**Recommended:** full tree in authenticated NVM for h <= 10; BDS (k=2) with an
auth-path cache for h = 16; BDS plus external authenticated node storage for
h = 20. The h=20 sets are the ones that need a real product decision, because
32 MiB of tree per key does not fit the on-chip budget.

### 3.4 Journal layout

Two identical slots, A and B, each:

| Field | Bytes | Notes |
| --- | ---: | --- |
| magic, version, algorithm id, levels | 16 | reject anything unexpected |
| generation (u64) | 8 | strictly increasing; rollback detector |
| index (u64) | 8 | the last reserved leaf |
| reserved (u64) | 8 | the leaf currently in use, or `UINT64_MAX` |
| auth path (`h*n`) | <= 640 | cache for the current subtree |
| tree cache (optional) | variable | BDS stacks or full small tree |
| HMAC-SHA-256 | 32 | over all preceding bytes, device-bound key |

At n=32, h=20, one slot is about 720 B plus the optional cache; two slots are
under 2 KiB, which fits comfortably in a 4 KiB NVM page and leaves the CSP
region for keys. A larger node store is a separate authenticated region with
its own generation counter.

### 3.5 Reserve-before-sign protocol

States: `Idle -> Reserved -> Signed -> Committed`.

1. **Reserve**: read the committed index `i`, write `reserved = i`, `index =
   i + 1` to the inactive slot, `fsync`, verify the read-back and MAC.
2. **Sign**: only with the `ReservationToken` for `i`; the key material is
   loaded into CSP SRAM.
3. **Commit**: write the new auth path/cache with `generation + 1`, `fsync`,
   mark the slot active.
4. **Abort**: burn the reservation; `i` is never returned to the pool.

Power loss matrix (must be tested at every point):

| Crash after | Recovery action |
| --- | --- |
| before reserve write | old index; `i` may be reused (never signed) |
| during reserve write | reject the torn slot by MAC; retry reservation |
| after reserve, before sign | burn `i`; advance to `i + 1` |
| during sign | burn `i`; signature may exist, so it must never be reused |
| after sign, before commit | burn `i`; recompute cache if needed |
| during commit | reject torn slot; use the previous committed state + burned reservation |

### 3.6 Monotonic floor

The authenticated journal alone cannot stop an attacker who restores an old
NVM image **and** an old MAC (both are on the same device). The floor must be
outside the rewritable region:

- **Best**: a hardware monotonic counter or secure element, exact per
  reservation.
- **Cost-constrained**: OTP floor updated in blocks (for example every 1024
  signatures) plus the journal. A rollback can then reuse at most the
  unflushed window, so the OTP block size is a security parameter and must be
  chosen and documented, not defaulted.
- **Never**: a plain NVM counter with no external anchor.

OTP has limited bits, which is exactly why the block size is a trade-off
between OTP wear and the rollback window.

### 3.7 Proposed hardware block: Stateful Signature Engine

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

Minimum registers (extending the existing schema, not replacing it):
`STS_INDEX`, `STS_RESERVED`, `STS_FLOOR`, `STS_GENERATION`, `STS_STATUS`,
`STS_COMMAND`, `STS_ERROR`, `STS_CACHE_ADDR/LEN`, `STS_ZEROIZE`.
The index comparator must be redundant and FI-guarded: two independent copies
plus a check that the new index is greater than both.

### 3.8 Threat model and mitigations

| Threat | Mitigation |
| --- | --- |
| NVM rollback/replay | device-bound HMAC, generation, external floor |
| NVM readout | CSP/keys not in NVM; journal holds public auth paths and index only (index is not secret but must be intact) |
| Fault injection on the compare | redundant counters, CFI guards, post-check |
| Power loss | reserve-before-sign, torn-write MAC rejection |
| Device cloning | PUF/OTP-bound MAC key, per-device provisioning |
| Side channel in treehash | constant-time WOTS chains and hash padding (PQCore CT evidence) |
| Exhaustion | terminal state before the last leaf |

### 3.9 Best proposed setup (summary)

| Layer | Proposal |
| --- | --- |
| Root | PUF-derived device key + OTP helper data; non-exportable |
| Floor | Hardware monotonic counter if available; otherwise OTP block floor with a documented window |
| Journal | two MACed slots in secure NVM, reserve-before-sign |
| Auth path | persisted with the journal for h <= 16; BDS stacks for h = 20 |
| Tree storage | full tree in NVM for h <= 10; BDS + external authenticated nodes for h = 20 |
| Hot secrets | 16 KiB CSP region only, zeroized on reset/tamper |
| Verification | pqverify trace contract comparing golden vs observed checkpoints |
| Provisioning | PQFoundry burns the initial index and root before release |

## 4. Key hierarchy

```text
OTP/PUF root
  -> device key-encryption key (KEK, non-exportable)
      -> firmware verification public key (trust anchor)
      -> state-journal MAC key
      -> DRBG seed protection
      -> attestation key
      -> session/transport keys
```

Only public keys and digests leave the CSP region. Each wrapped key carries its
purpose, algorithm and generation; a handle is invalid after zeroize or reset.

## 5. Memory budget

| Region | Bytes | Notes |
| --- | ---: | --- |
| Stack | 64 KiB | normative; canary guard above |
| RAM | 192 KiB | data/bss and buffers |
| CSP | 16 KiB | keys, DRBG state, journal MAC key |
| Journal slots | <= 2 x ~2 KiB | plus external node store |
| Auth path | <= 640 B | h=20, n=32 |

## 6. Verification requirements

- Unit and fault-injection suites on the host simulator.
- Power-loss injection at every journal commit point.
- Sanitizers (ASan/UBSan) and stack-budget analysis.
- Constant-time evidence comes from PQCore's ctgrind/Callgrind work, not from
  firmware timing tests.
- Multi-platform boot evidence: x86_64 host-sim, RV32IMAC (and additional
  targets as they are added) under qemu.
- Trace comparison through the PQVerify trace contract once RTL exists.
- HIL, TVLA and silicon tests remain hardware-blocked.

## 7. Open decisions

1. Exact floor mechanism: discrete monotonic counter vs OTP block floor and
   its window size.
2. Which XMSS/HSS parameter sets are product-supported (h=20 needs external
   NVM or BDS).
3. Whether the tree node store is on-chip NVM or external flash.
4. A/B update layout and recovery policy.
5. Attestation key provisioning and its root.

## 8. FPGA and ASIC mapping

The accelerator RTL is shared between the SKY130 ASIC and FPGA prototyping;
only the synthesis/PnR backend changes (`Yosys -> nextpnr` versus
`Yosys -> OpenROAD -> SKY130`). The firmware must not assume either one: the
HAL MMIO contract is the same and the memory sizes are parameters.

Measured for the PQCore CSR stub (2026-12-22, build-only, no board):

| Device | Logic | I/O | Memory | fmax (48 MHz constraint) |
| --- | --- | --- | --- | --- |
| iCE40 HX8K CT256 | 649 / 7680 cells (8.5%) | 190 / 256 | 0 | 264.55 MHz |
| ECP5 85F CABGA381 | 818 / 83640 LUT, 362 FF (1%) | 190 / 365 | 0 / 208 BRAM | 231 MHz |

Estimated growth (not measured): a Keccak-f[1600] core is roughly 5-15k
LUTs, one ML-KEM/ML-DSA NTT pipeline roughly 10-30k, and a full
multi-algorithm datapath 100-300k. HX8K can host the CSR plus one small hash
core; ECP5 85F can host the CSR plus Keccak and one NTT; the full device needs
a large FPGA (Artix-7 200T class or larger).

Memory is the sharp limit: HX8K has about 16 KiB of BRAM, less than the
64 KiB MMIO window plus the 32 KiB shared-I/O window; ECP5 85F has about
468 KiB, enough for the window, rings and instruction RAM. The memory wrapper
must therefore map to BRAM on FPGA and to SRAM macros on ASIC.

Transport: iCE40 has no SerDes (UART/SPI only); ECP5 has serial transceivers
but no PCIe hard core; PCIe HIL needs a board with PCIe (Zynq/Artix-7 with
XDMA or a dedicated PCIe-FPGA card).

ASIC-only blocks cannot be mapped: TRNG, PUF, OTP/eFuse, tamper detectors and
analog. On FPGA they are behavioral models or external parts
(`bsp/sim_host`), never production equivalents. Clock/reset generation lives
in a target wrapper with a CDC boundary, not in the core RTL.

Method for keeping one source tree valid for both:

1. Technology-neutral RTL (inferrable logic only; no FPGA primitives, no
   SKY130 cells).
2. Parameterized memory sizes so an FPGA target can shrink the MMIO window.
3. Wrappers for memories (`bram_or_sram`), I/O (`pad_or_pin`) and clocks
   (`pll_or_mmcm`).
4. A shared register schema and constraint contract; only the backend differs.
5. The register-schema checker is the contract test for both flows.

Next steps: an `hw/fpga/ecp5/Makefile` in PQCore (PnR is proven; packing needs
`prjtrellis`), then a Keccak core beside the CSR stub to measure real LUT
growth, then the memory wrapper. A bitstream is build-only evidence: without a
board there is no FPGA run.

## 9. Non-claims

No hardware has been tested. No PUF, OTP, tamper, power-loss or side-channel
behavior has been measured. No FIPS 140-3, CC, EUCC or MISRA compliance is
claimed, and no registry row changes because of this document.
