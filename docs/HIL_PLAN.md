# Hardware-in-the-loop (HIL) plan

Status: **plan only - not executed.** No FPGA, board or silicon is attached,
and no HIL result is claimed. The current block is recorded in
`docs/HARDWARE_EVIDENCE.md` ("HIL regression (72 h AND 100,000 vectors) -
Blocked, not run").

This plan defines what the HIL exit criteria would test and how a run would be
judged. It does not change the exit criteria and it does not invent hardware
that exists.

---

## 1. Exit criteria (owner-locked)

From `docs/ROADMAP.md` (decision 8 and phase P4):

> **HIL requires 72 hours AND 100,000 vectors.** Both conditions must hold on
> the FPGA target: 72 continuous hours without a protocol timeout or framing
> desync, and 100,000 executed test vectors. Either one alone is not an exit.

Both conditions are required. The source does not define the granularity of a
"vector"; section 3 proposes one that must be frozen before a run.

---

## 2. What each criterion would test

### 72 continuous hours

| Property | Observation |
| --- | --- |
| The firmware keeps running under sustained traffic | Heartbeat/log timestamps with no gap |
| The transport never times out or loses framing | Zero protocol timeouts, zero framing desyncs in the retained log |
| The watchdog is kicked only in the main loop and never expires unexpectedly | Watchdog kick/expiry counters |
| Entropy health stays green; a forced failure halts key generation and signing | Entropy health log; fault-injection record |
| The stateful-signature index never repeats across reboots and power cycles | Journal/OTP floor records, start and end index |
| Recovery after planned power cuts is deterministic | Per-cut journal recovery log |
| No unexplained reset or fault latch | Reset cause counters, fault latch dump |

The source states the first two ("without a protocol timeout or framing
desync"). The remaining rows are properties this plan would measure because
the firmware implements them; they are not additional exit criteria.

### 100,000 executed vectors

| Property | Observation |
| --- | --- |
| Every command path works on the target | Per-command pass/fail counts |
| Negative inputs are rejected | Rejection class per vector |
| Secure boot accepts valid images and rejects tampered ones | Boot verification record per boot |
| Crypto services agree with the simulation baseline | Golden trace comparison (PQVerify trace contract, when available) |
| Fail-closed paths stay fail-closed | Injected null engine / unhealthy entropy vectors |

The roadmap exit criterion (`docs/ROADMAP.md` P4) also says "logs retained and
no protocol timeout or framing desync", so logs are part of the criterion.

---

## 3. Vector definition (proposal - must be frozen before the run)

A **vector** is one framed request/response transaction with:

- a request frame (CRC-framed, from the `pqforge_hal` transport v1 format),
- the expected response (payload digest or full payload),
- the expected service indicator and error code,
- a retained log record (sequence number, timestamp, request digest, response
  digest, pass/fail).

The source does not define the vector granularity, so this proposal needs an
owner decision before a run. It is deliberately aligned with the existing
host-side driver (`scripts/run_uart_transport.py`) and the unit tests that
already produce request/response pairs.

Vector sources:

- the request/response cases in `tests/unit/test_transport.cpp`,
  `test_protocol.cpp` and `test_attestation.cpp`;
- the signed-image positive and negative cases in
  `tests/unit/test_rv32_secure_boot.cpp`;
- the journal and A/B power-loss cases from `tests/unit/test_nvm_journal.cpp`
  and `test_ab_update.cpp`, replayed as target sequences where the target has
  NVM;
- PQVerify golden traces once the trace contract exists
  (`docs/FIRMWARE_REQUIREMENTS.md` `FR-OBS-02`).

---

## 4. Required bench

Nothing below is selected or present. The sources disagree on which board is
the eventual target, so the plan lists what the documents say instead of
picking one.

### 4.1 Device under test (FPGA)

| Option | Source | Note |
| --- | --- | --- |
| Kintex-7 FPGA prototype | `docs/HARDWARE_EVIDENCE.md`, `docs/ROADMAP.md` | Blocked: no board, bitstream or Xilinx toolchain in this environment |
| iCE40 HX8K / ECP5 85F | `docs/PLATFORMS.md`, `docs/FIRMWARE_REQUIREMENTS.md` section 8 | Build-only flows; the CSR stub fits, a full device does not |
| Artix-7 200T class or larger | `docs/FIRMWARE_REQUIREMENTS.md` section 8 | "Estimated" to host the full multi-algorithm datapath |
| PCIe-capable board (Zynq / Artix-7 with XDMA) | `docs/FIRMWARE_REQUIREMENTS.md` section 8 | Needed if the HIL transport is PCIe; iCE40 has no SerDes |

The board must be able to run the firmware image, expose the UART (or the
chosen transport), and host the PQForge accelerator window.

### 4.2 PQ accelerator

- The PQForge accelerator over the 64 KiB HAL window at `0x30000000`, with the
  generated register contract (`pqforge_hal/register_schema.toml`).
- A register-level baseline already exists: PQCore's `pqforge_csr` stub and its
  Verilator harness (112 MMIO checks). The firmware/CSR co-simulation is
  `make -f Makefile.pqfw test-verilator-cosim`.
- There is no accelerator datapath in RTL yet
  (`docs/RTL_COSIM_AND_ACCELERATION.md` section 0), so a HIL run today could
  exercise registers, rings and doorbells but not accelerated cryptography.
  Crypto vectors need the datapath.

### 4.3 Entropy

- A real entropy source on the board (TRNG/QRNG) behind `hal::IEntropy`, with
  `pqcore-entropy` performing health tests and conditioning.
- Characterization evidence (SP 800-90B) belongs to `pqcore-entropy` and is
  outside this repository (`docs/HARDWARE_EVIDENCE.md`).

### 4.4 OTP / PUF

- A real eFuse array or secure element for the root key material, SVN floor,
  lifecycle and debug lock. On FPGA these are behavioral models or external
  parts, never production equivalents
  (`docs/FIRMWARE_REQUIREMENTS.md` section 8).
- Provisioning must burn the initial stateful-signature index and root before
  the run (`FR-STS-12`, planned).
- The firmware software path (`PufSim`, `SecureElementSim`, `OtpMap`,
  `boot::Provisioning`) runs in simulation only. On the bench the same APIs
  must be backed by the real parts below; a bench with models proves the
  firmware flow, not the silicon.

#### PUF characterization procedure and pass criteria (hardware)

1. Mount the device, power-cycle at least 30 times across the operating
   temperature range (cold, room, hot) and the two supply corners.
2. At each power-up, capture the raw SRAM-startup response (never leaving the
   secure test jig) and reconstruct the root from the helper data.
3. Estimate the per-boot bit-error rate `p̂` per temperature/voltage point.
4. Pass criteria (recorded per device in OTP provisioning metadata):
   - reconstruction succeeds within `R` attempts on every boot of the run;
   - the worst measured `p̂` keeps `p̂^(R*B)` far below the false-positive
     budget agreed at provisioning (the one-way OTP fallback is irreversible);
   - no boot crosses the configured correction threshold;
   - the helper data is stable (no bit flips in OTP) and the response shows no
     aging drift beyond the measurement window.
5. Fail criteria: any reconstruction failure at the nominal point, helper
   corruption, or a measured `p̂` that would make `R`/`B` exceed the OTP
   fallback policy. The response is to record the device, not to widen the
   threshold.
6. `R`, `B`, the threshold and `p̂` are written to OTP as provisioning
   metadata; there is no fixed default.

#### OTP provisioning by PQFoundry (hardware)

- PQFoundry owns the burn ceremony and the custody record. The firmware never
  burns the root/helper, the fallback root or the trust-anchor digest itself
  in production; it verifies what was burned.
- Regions per `boot::OtpMap`: root/helper 512 B, 8 domain-floor entries of
  64 B, 1024 B reserved pool. The provisioning record carries the SVN floor,
  the PUF `R`/`B`/threshold, the lifecycle and debug-lock state and the
  attestation height.
- OTP bits are one-way: a mis-burned word retires the device, so the ceremony
  verifies the image and the intended values before the first burn.

#### Secure-element procurement requirements (hardware)

- Tamper-resistant part with one monotonic counter range per domain (boot,
  attestation, signing, recovery, reserved), no reset and no decrement.
- Mutual authentication with a device-unique symmetric key provisioned in OTP,
  HMAC challenge-response (the firmware contract is `hal::ISecureElement` and
  `hal::ISeMac`); SPI transport.
- Published endurance and a wear strategy; the firmware's block floor must
  stay below the SE counter at all times.
- Failure policy: absent, unresponsive, MAC failure or a counter below the OTP
  floor refuses signing and latches.
- The part is not selected: procurement is an owner decision.

#### Provisioning ceremony (hardware)

1. Verify the PQFW image header and digest; an invalid image burns nothing.
2. Enroll the PUF (PQFoundry), burn helper data and the fallback root (or
   record the OTP-root-only decision).
3. Record `R`/`B`/threshold and the domain-floor entries.
4. Burn the trust-anchor digest (public key digest) and the attestation height.
5. Burn the lifecycle to Provisioned and lock debug before Operational.
6. Device-side: derive the KEK, load the journal MAC and attestation keys into
   the vault, export only public data, record the digest chain.
7. Append the ceremony transcript to the PQFoundry audit chain; custodians
   under the 3-of-5 policy sign the record.

#### Trust-anchor reissue after the HSS P0

Every multi-level HSS trust anchor must be retired and reissued after the
`pqcore-lms` HSS P0 fix lands (`docs/READINESS_PLAN.md` item 1). Until then no
HSS anchor is treated as durable, and the firmware does not enable HSS signing.

#### What must be re-verified on silicon

- PUF stability and helper-data durability over temperature, voltage and aging.
- OTP one-way behavior and the map boundaries (no overlapping regions).
- SE counter monotonicity, authentication, rollback latch and endurance.
- Vault zeroize with per-slot read-back (R2-15) and handle invalidation after
  reset.
- Provisioning resume after power loss at every step on the real flash/OTP.
- No secret in any exported attestation, log or transport frame (challenger
  re-verifies the public digest only).
- Whole-boot stack high-water on the final RV32 image (45,844 of 65,536 bytes
  / `0xB314` in the 2026-12-30 qemu RV32 normal image; RV64 43,160 B / `0xA898`).

### 4.5 Host and instruments

| Item | Purpose |
| --- | --- |
| Host running the vector driver and log collector | Feed frames, verify responses, retain evidence |
| UART adapter (or the chosen transport) | Byte stream to the DUT |
| Programmable power supply | Planned power cuts for the recovery vectors |
| Debug probe with OpenOCD | Flash/bitstream loading, crash capture (locked once the debug fuse is burned) |
| Logic analyzer on the UART | Independent check of framing desyncs |
| Bench DMM/scope (optional) | Rails, clock, temperature during the soak |
| Storage for logs | The exit criterion requires retained logs |

---

## 5. Procedure (proposed)

1. **Bench qualification**
   - Build the target image from a clean checkout; record the ELF SHA-256 and
     the FPGA bitstream hash.
   - Read back the register contract (`CSR.VERSION`, PMP entries if RV32) and
     record it.
   - Establish the simulation baseline: the same vectors under the host/Verilator
     target first. Roadmap decision 6 requires no stage to be skipped and
     rejects an FPGA result without the matching simulation baseline.
2. **Power-loss campaign** (before the soak)
   - Cut power at every journal/A-B commit point, planned and recorded.
   - After each cut: boot only a verified image, burn any possibly-signed
     leaf, never reuse an index.
3. **Soak + vector run**
   - Start the 72-hour timer and feed vectors continuously.
   - Planned power cuts and a forced entropy failure are part of the vector
     set; each is timestamped and expected.
   - Keep a heartbeat and the full log.
4. **Stop and report**
   - Stop only when both 72 hours and 100,000 executed vectors are reached,
     or when a fail condition appears.
   - Archive logs, hashes and the bench record.

Whether the 72-hour soak and the 100,000 vectors must be one run is not stated
in the source; this plan proposes one continuous run and marks it for owner
confirmation.

---

## 6. Measurements to record

| Group | Fields |
| --- | --- |
| Identity | UTC start/end, firmware version, ELF SHA-256, bitstream hash, board serial, bench ID |
| Environment | Ambient temperature, supply rails, clock frequency (measured, not nominal) |
| Duration | Continuous uptime, longest gap in the heartbeat |
| Traffic | Vectors attempted / executed / passed / failed, per command |
| Transport | Protocol timeouts, framing desyncs, resyncs, CRC errors, bytes in/out |
| Watchdog | Kicks, early kicks refused, expiries, resets |
| Entropy | Health verdicts, failures, DRBG reseeds, forced-failure events |
| State | Journal reservations / commits / burns / recoveries, committed index at start and end, OTP floor |
| Boot | Boot count, verified/unverified results, A/B active slot, SVN |
| Faults | Latched fault codes, zeroize attempts and results, reset causes |
| Power | Planned cuts, unplanned losses, recovery outcome per cut |
| Stack | High-water mark per run |

Logs must contain no secret material: public digests only
(`docs/FIRMWARE_REQUIREMENTS.md` `FR-KEY-04`).

---

## 7. Pass / fail rules

A run **passes** only when all of the following hold:

1. Continuous duration >= 72 hours, with no unexplained reset and no heartbeat
   gap larger than the agreed poll interval.
2. Executed vectors >= 100,000, and every executed vector has a retained log
   record with its expected outcome.
3. Zero protocol timeouts and zero framing desyncs (the exit criterion).
4. Zero failed vectors that are not explained and accepted as known-negative
   expectations.
5. No stateful-signature leaf reuse: the end index equals the start index plus
   every issued leaf, and every burned reservation is accounted for.
6. No boot of an unverified image, including after every planned power cut.
7. Entropy health continuous; the forced failure halts key generation and
   signing as required.
8. Every watchdog expiry is explained by the planned test; no kick outside the
   window in normal operation.
9. Logs are complete and their chain/digests verify.
10. No fault latch is left unexplained.

A run **fails** on any of: a timeout or desync, a leaf reuse, an unverified
boot, a missing log, an unexpected vector mismatch, an unexplained reset or
fault, or a duration/vector count below the threshold at stop.

A run that stops early is **inconclusive**, not a pass. A power cut is a
failure of the run unless it was planned and recovered as above.

---

## 8. What HIL would still not prove

- No FIPS 140-3, CC or EUCC validation: HIL is engineering evidence, not
  certification (`docs/ROADMAP.md` decision 13,
  `docs/FIPS_BOUNDARY.md`).
- No side-channel or fault-injection resistance claim.
- Nothing about SKY130/SKY90-FD silicon behavior.
- Nothing about production key provisioning unless the bench actually has
  production-equivalent OTP/PUF parts.

---

## 9. Current blockers

| Item | Status |
| --- | --- |
| FPGA board and toolchain | Blocked - none in this environment |
| PQ accelerator datapath in RTL | Not present yet; CSR stub only |
| Real TRNG/QRNG and SP 800-90B evidence | Out of scope here; `pqcore-entropy` |
| OTP/PUF hardware | Blocked - models only |
| HIL harness and vector corpus | Not written; vector definition not frozen |
| Power-cut rig | Not available |

When those exist, the run starts from the simulation baseline and records
everything above.
