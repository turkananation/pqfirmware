# CI: Tier-1 firmware evidence

Status: workflows and helper scripts in this repository; validated locally as
recorded at the end of this document. Nothing here is a silicon, timing,
power, side-channel or certification result. Every job runs in host simulation
or qemu emulation - qemu is not the PQForge device, and the host process is not
the target CPU.

The pre-existing `.github/workflows/ci.yml` (host tests, sanitizers, RISC-V
boot) is unchanged. This build-out adds:

| Workflow | Trigger | Jobs |
| --- | --- | --- |
| `.github/workflows/firmware-ci.yml` | push to `main`, pull request, manual | boot-matrix, live-pqcore, capability-demo, protocol-conformance, attestation-e2e, measure-budget, fault-injection, verilator-cosim, cross-arch, abi-surface |
| `.github/workflows/firmware-nightly.yml` | nightly cron (03:17 UTC), manual | fuzz-protocol |

Every job runs an existing make target or a helper script in `scripts/ci/`;
there are no placeholder steps. Each job writes its raw log and a JSON verdict
under `artifacts/<job>/` and uploads that directory as an artifact.

## 1. Runner toolchains

All jobs run on `ubuntu-24.04`. Actions are pinned to full commit SHAs, with
the release tag in a trailing comment, matching `ci.yml` (SHA pinning is
required before a workflow is trusted for supply-chain security).

| Toolchain | Version used | Where |
| --- | --- | --- |
| GCC / g++ | runner default (13.x on 24.04) | every host build |
| RISC-V cross GCC | `gcc-riscv64-unknown-elf` / `g++-riscv64-unknown-elf` | RV32/RV64 jobs |
| ARM cross GCC | `gcc-arm-none-eabi` / `g++-arm-none-eabi` | Cortex-M3 job |
| QEMU system | `qemu-system-misc` (RV32/RV64), `qemu-system-arm` (MPS2) | boot jobs |
| QEMU user | `qemu-user` (`qemu-aarch64`, `qemu-s390x`, `qemu-riscv64`) | cross-arch, attestation |
| RISC-V Linux cross GCC | `g++-riscv64-linux-gnu` + `libc6-dev-riscv64-cross` | attestation fixture |
| Rust | 1.100.0, targets `riscv32imac-unknown-none-elf` and `riscv64gc-unknown-linux-gnu` | any job that builds the no_std shim or PQCore |
| PQCore | sibling clone of `https://github.com/turkananation/pqcore` | jobs that link the C ABI or the shim |
| Verilator | Ubuntu package (5.x) | verilator-cosim |
| Clang / libFuzzer | Ubuntu `clang` 18 | nightly fuzzing |

The PQCore clone is not pinned to a commit yet (same TODO as `ci.yml`): the
checkout should be pinned before this is trusted.

The apt package lists follow `docs/SETUP.md`. `gcc-riscv64-unknown-elf` and
`gcc-arm-none-eabi` already ship the C++ driver (`riscv64-unknown-elf-g++`,
`arm-none-eabi-g++`), so the separate `g++-*` package names used by `ci.yml`
are omitted - they have no install candidate. Sibling repositories are cloned
from the same organisation; a private repository needs a token with read
access (the workflows request only `contents: read`).

## 2. Job reference

### boot-matrix

- **Runs**: `scripts/ci/boot_matrix.py` on a four-platform matrix:
  `run-firmware` (x86-64 host sim), `run-firmware-riscv32` (qemu RV32IMAC),
  `run-firmware-riscv64` (qemu RV64GC), `run-firmware-arm-cortexm3`
  (qemu-system-arm MPS2 AN385, semihosting).
- **Proves**: each platform actually boots and prints the recorded lines; the
  RV32 and RV64 boots verify LMS, HSS and ML-DSA-65 signed images with the
  no_std shim; RV32 additionally rejects a tampered ML-DSA image, a tampered
  LMS payload and a corrupted LMS signature, and refuses an all-null engine
  table. The whole-boot stack high-water is parsed and checked against the
  64 KiB budget on RV32/RV64.
- **Does not prove**: anything about silicon, timing, interrupts, power or the
  accelerator. The host and Cortex-M3 bring-up images run the shared
  application session only and link no signed-image verification, so their
  signature-matrix cells are recorded as not applicable, with a reason, in
  `scripts/ci/boot_matrix.json` - never as a silent pass.
- **Artifacts**: `artifacts/boot-matrix/<platform>.log` (full console) and
  `<platform>.json` (exit code, stack high-water, headroom, per-cell matrix).
- **Runtime budget**: CI timeout 60 min; local qemu boots are seconds each.
- **Local**: `python3 scripts/ci/boot_matrix.py --platform qemu_riscv32`

### live-pqcore

- **Runs**: `scripts/ci/live_pqcore.py` -> `make -f Makefile.pqfw test-pqcore`
  against a real PQCore C ABI checkout.
- **Proves**: the whole layered host suite, including the PQCore-only tests,
  passes when linked with `libpqcore_ffi.a`; the script publishes the exact
  check and failure counts.
- **Does not prove**: that PQCore is correct or validated - it is the
  dependency under test. A red suite fails the job.
- **Artifacts**: `artifacts/live-pqcore/test-pqcore.log`, `live-pqcore.json`.
- **Runtime budget**: CI timeout 60 min.
- **Local**: `python3 scripts/ci/live_pqcore.py`

### capability-demo

- **Runs**: `scripts/ci/capability_demo.py` ->
  `make -f Makefile.pqfw measure-pqcore`.
- **Proves**: every operation the PQCore C ABI exposes actually runs on the
  host (ML-DSA 44/65/87 keygen/sign/verify, ML-KEM 512/768/1024
  keygen/encaps/decaps, SLH-DSA-128f, SHA-256, SHA3-256, random bytes,
  LMS/HSS verify), with its observed result, output size, per-operation stack
  high-water and heap peak. The rendered table is the visible "display
  signing" proof and is written to `$GITHUB_STEP_SUMMARY`.
- **Does not prove**: timing, constant-time behaviour, side-channel resistance
  or that the host numbers apply to RV32/RV64 - the harness runs on an explicit
  2 MiB mmap()ed stack and ADR 0008 says host numbers are not target numbers.
- **Artifacts**: `artifacts/capability-demo/measure-pqcore.log`,
  `capability-demo.json` (parsed rows).
- **Runtime budget**: CI timeout 60 min.
- **Local**: `python3 scripts/ci/capability_demo.py`

### protocol-conformance

- **Runs**: `scripts/ci/protocol_conformance.py --rv32 --self-test`. Request
  frames from `tests/conformance/protocol_v1.json` are replayed through the
  host command session (`tools/protocol_conformance`, built with
  `make -f Makefile.pqfw -f tools/protocol_conformance/host.mk
  protocol-conformance-host`) and through the RV32 qemu UART transport, one
  boot per request. Responses must equal the committed golden bytes on both.
- **Proves**: the framed protocol is deterministic and byte-identical on the
  x86-64 host and on RV32 - framing, CRC-32C, sequence/replay acceptance,
  dispatch, response framing. A changed response prints a unified diff and
  fails; `--self-test` mutates one golden byte and asserts the comparator
  catches it, so "no diff" is a proven observation.
- **Does not prove**: signature determinism (the transcript deliberately uses
  unsigned commands; the attestation job covers the signed quote), or anything
  about other platforms.
- **Artifacts**: `artifacts/protocol-conformance/{requests.bin,
  host-responses.bin, host-transport.log, protocol-conformance.json}`.
- **Runtime budget**: CI timeout 60 min; local replay is one qemu boot per
  entry.
- **Local**: `python3 scripts/ci/protocol_conformance.py --rv32 --self-test`
  (after `make -f Makefile.pqfw firmware-riscv32` and the host tool build)

### attestation-e2e

- **Runs**: `scripts/ci/attestation_e2e.py`: boots the RV32 image with a fixed
  32-byte nonce, captures the quote response frame, checks the quote policy
  fields, verifies the LMS signature in a separate process through PQCore's C
  ABI (`tools/attest/verify_quote.cpp`), derives the public key from the
  public test seed with `tools/attest/quote_fixtures.cpp` (which links the
  no_std shim built for the host), and cross-checks the measurement.
- **Proves**: the quote the firmware produced is a genuine signed statement:
  the signature verifies under an independently derived key, the nonce/SVN/
  stage/algorithm fields are what the caller asked for, and the measurement
  digest equals `SHA3-256(SHA3-256(image))` recomputed from the signed image
  found inside the built ELF. The ELF SHA-256 is recorded.
- **Does not prove**: that the LMS test key is a production attestation root -
  it is public test data - or that the measurement covers the whole ELF: the
  firmware measures the embedded signed image (that is what the boot verifies),
  not the ELF file, so the cross-check is against the image bytes located in
  the ELF, not the ELF digest itself.
- **Artifacts**: `artifacts/attestation-e2e/{uart-capture.bin, quote.bin,
  lms-public-key.hex, verify-quote.log, attestation-e2e.json}`.
- **Runtime budget**: CI timeout 60 min.
- **Local**: `python3 scripts/ci/attestation_e2e.py`

### measure-budget

- **Runs**: `scripts/ci/measure_budget.py`, which runs
  `measure-pqcore` (host), `run-firmware-riscv32-measure` and
  `run-firmware-riscv64-measure`, parses every per-operation stack high-water
  and compares it with `scripts/ci/stack_budget.json`.
- **Proves**: every operation still fits its platform's declared budget, or
  is one of the recorded over-budget operations that the shim refuses on
  device; a *new* over-budget operation fails, a recorded one that starts
  fitting fails (stale table), and any operation growing more than 10% over
  its recorded baseline fails. An operation with no baseline fails - nothing
  is accepted on an unmeasured assumption.
- **Does not prove**: a formal worst-case bound. Stack painting is a runtime
  high-water observation; the static call-graph check remains
  `make -f Makefile.pqfw check-stack`.
- **Budget table**: declared budgets are seeded from ADR 0008
  (`docs/adr/0008-per-platform-stack-budget.md`): 65,536 B floor on every
  platform. `host_sim` is not budget-enforced because its measurement harness
  runs on an explicit 2 MiB stack (ADR 0008: host numbers are not target
  numbers); growth is still enforced there. `qemu_arm_mps2`, `host_sim_aarch64`, `host_sim_s390x`, `qemu_aarch64_virt` (s390x-virt scaffold via Renode job) has no per-op
  measurement target, so its row records the declared floor only.
- **Artifacts**: `artifacts/measure-budget/<platform>.log`,
  `measure-budget.json`.
- **Runtime budget**: CI timeout 90 min (three measurement images).
- **Local**: `python3 scripts/ci/measure_budget.py`
  (`--update-baseline` only when deliberately re-recording the table).

### fault-injection

- **Runs**: `scripts/ci/fault_injection.py` -> the `fault-injection` and
  `fault-injection-asan` targets of
  `tools/fault_injection/fault_injection.mk`. That binary links the existing
  fault-injection translation units (`tests/fault_inject/`) plus the
  handoff-crash-point and NVM power-loss matrices (`test_boot_handoff`,
  `test_nvm_journal_power_loss_matrix`) with a small driver.
- **Proves**: injected bit flips in the FSM, zeroize path and counters are
  detected and latched; deterministic crash points during reserve/compare/
  sign never reissue a leaf; a torn journal slot is rejected. The ASan+UBSan
  build proves the same code has no memory or UB error on those paths
  (UBSan halts on the first error).
- **Does not prove**: real power cuts or physical (laser/glitch) faults - the
  crash points are deterministic error returns and the hooks model bit flips.
- **Artifacts**: `artifacts/fault-injection/{fault-injection,
  fault-injection-asan}.log`, `fault-injection.json`.
- **Runtime budget**: CI timeout 60 min.
- **Local**: `python3 scripts/ci/fault_injection.py`

### verilator-cosim

- **Runs**: `make -f Makefile.pqfw test-verilator-cosim`, which builds PQCore's
  Verilated CSR model with PQCore's own Makefile and runs the host suite with
  the model linked in-process.
- **Proves**: the firmware MMIO adapter drives the real RTL register stub -
  CSR version read, command write/read-back, W1C tamper, zeroize strobe,
  H2D doorbells - and fails closed without the model. The model's own
  testbench (112 MMIO checks) runs first.
- **Does not prove**: a cryptographic accelerator datapath - the CSR stub has
  registers only; the accelerator path is a typed `kUnsupported`. Verilator is
  not the device.
- **Artifacts**: `artifacts/verilator-cosim/test-verilator-cosim.log`.
- **Runtime budget**: CI timeout 60 min.
- **Local**: `make -f Makefile.pqfw test-verilator-cosim`

### cross-arch

- **Runs**: `make -f Makefile.pqfw run-firmware-aarch64 run-firmware-s390x
  run-firmware-arm-cortexm3`.
- **Proves**: the same host-sim firmware image builds and executes on
  AArch64 (qemu-user), on big-endian s390x (qemu-user) and on a bare-metal
  Cortex-M3 (qemu-system-arm MPS2, semihosting). Exit code 0 is the
  application pass code.
- **Does not prove**: bare-metal AArch64 or s390x boot - the first two are
  Linux user-mode processes; the Cortex-M3 image is bring-up only (no MPU,
  interrupts or watchdog).
- **Artifacts**: `artifacts/cross-arch/cross-arch.log`.
- **Runtime budget**: CI timeout 60 min.
- **Local**: `make -f Makefile.pqfw run-firmware-aarch64 run-firmware-s390x
  run-firmware-arm-cortexm3`

### abi-surface

- **Runs**: `make -f Makefile.pqfw check-abi`
  (`scripts/check_abi_sync.py`) and `scripts/sync-pqforge-hal-regs.sh
  --check`.
- **Proves**: the vendored `pqforge_hal` register header and its provenance
  are byte-identical to the sibling repository, and the pqfw mirrors of the
  pqforge_hal, pqcore and pqfoundry headers compile against the real headers
  with their static assertions intact.
- **Does not prove**: semantic compatibility of every consumer - only the
  mirrored constants and layouts.
- **Artifacts**: `artifacts/abi-surface/{check-abi.log,
  sync-regs-check.log}`.
- **Runtime budget**: CI timeout 30 min.
- **Local**: `make -f Makefile.pqfw check-abi &&
  scripts/sync-pqforge-hal-regs.sh --check`

### fuzz-protocol (nightly)

- **Runs**: `scripts/ci/fuzz_protocol.py --max-total-time 300`: checks every
  corpus seed really parses as a frame, then fuzzes the frame stream decoder
  and codec for five minutes with libFuzzer + ASan + UBSan.
- **Proves**: no crash, out-of-bounds read, UB or decoder/codec disagreement
  was found by coverage-guided fuzzing over arbitrary UART byte streams; the
  corpus is not garbage (each seed is a valid frame).
- **Does not prove**: absence of bugs - fuzzing is bounded. A crash saves the
  reproducer as an artifact.
- **Artifacts**: `artifacts/fuzz-protocol/{build.log, fuzz.log,
  fuzz-protocol.json}` plus any crash input.
- **Runtime budget**: CI timeout 30 min (5 minutes of fuzzing).
- **Local**: `python3 scripts/ci/fuzz_protocol.py --max-total-time 300`

## 3. Running everything locally

Prerequisites are the packages in `docs/SETUP.md` section 3 plus a PQCore
checkout at `../pqcore`. Each helper script takes the artifact directory
optionally and prints its Markdown block to stdout when
`$GITHUB_STEP_SUMMARY` is unset. A full local pass, cheapest job first:

```sh
# Host-only jobs
python3 scripts/ci/fault_injection.py
python3 scripts/ci/fuzz_protocol.py --runs 20000

# Jobs that need ../pqcore
python3 scripts/ci/capability_demo.py
python3 scripts/ci/live_pqcore.py
make -f Makefile.pqfw test-verilator-cosim

# Jobs that need the RISC-V toolchain and qemu
python3 scripts/ci/boot_matrix.py --all
python3 scripts/ci/protocol_conformance.py --rv32 --self-test
python3 scripts/ci/attestation_e2e.py
python3 scripts/ci/measure_budget.py

# Cross toolchains
make -f Makefile.pqfw run-firmware-aarch64 run-firmware-s390x run-firmware-arm-cortexm3

# ABI siblings
make -f Makefile.pqfw check-abi && scripts/sync-pqforge-hal-regs.sh --check
```

## 4. Local validation record

Workflows cannot run on this host; every script and make target the workflows
invoke was executed locally at least once. The exact commands and observed
results are recorded here.

| Job | Local command | Observed |
| --- | --- | --- |
| abi-surface | `make -f Makefile.pqfw check-abi` | `check_abi_sync: PASS (pqcore.h, pqforge_hal_regs.hpp, pqfoundry.h)`; all four mirrors PASS |
| abi-surface | `scripts/sync-pqforge-hal-regs.sh --check` | `pqforge_hal register header and provenance are in sync (v0.3.0-1-g86799c4)`, exit 0 |
| boot-matrix | `python3 scripts/ci/boot_matrix.py --platform host_sim` | PASS, exit 0 |
| boot-matrix | `python3 scripts/ci/boot_matrix.py --platform qemu_riscv32` | PASS, qemu exit 0, stack high-water 45,844 B (`0xB314`) of 65,536 B |
| boot-matrix | `python3 scripts/ci/boot_matrix.py --platform qemu_riscv64` | PASS, qemu exit 0, stack high-water 43,160 B (`0xA898`) of 65,536 B |
| boot-matrix | `python3 scripts/ci/boot_matrix.py --platform qemu_arm_mps2` | PASS, qemu exit 0 |
| protocol-conformance | `python3 scripts/ci/protocol_conformance.py --rv32 --self-test` | host and RV32 responses identical to the golden transcript (3 entries); comparator self-test detected the mutated byte; PASS |
| fault-injection | `python3 scripts/ci/fault_injection.py` | `fault-injection`: 1909 checks, 0 failures; `fault-injection-asan`: 1909 checks, 0 failures; PASS |
| verilator-cosim | `make -f Makefile.pqfw test-verilator-cosim` | PQCore model testbench `PASS: 112 MMIO checks`; suite 5588 checks, 0 failures, PASS |
| cross-arch | `make -f Makefile.pqfw run-firmware-aarch64 run-firmware-s390x run-firmware-arm-cortexm3` | exit 0; aarch64 and big-endian s390x under qemu-user, Cortex-M3 under qemu-system-arm (`boot: PASS`) |
| fuzz-protocol (nightly) | `python3 scripts/ci/fuzz_protocol.py --runs 2000` and `--max-total-time 30` | three corpus seeds all valid frames; both the run-count and the time-budget paths fuzzed under ASan+UBSan with no crash, PASS |
| capability-demo | `MAKEFLAGS="-o pqcore-engine" python3 scripts/ci/capability_demo.py` | `RESULT: PASS (0 failure(s))`, 44/44 measured rows PASS (ML-DSA 44/65/87, ML-KEM 512/768/1024, SLH-DSA-128f, hashes, random, LMS/HSS); worst stack ML-DSA-87 keygen 291,304 B; heap peak 0 on every row |
| live-pqcore | `python3 scripts/ci/live_pqcore.py` | 5654 checks, 0 failures, `make` exit 0, PASS (this also ran the `pqcore-engine` target) |
| measure-budget | `MAKEFLAGS="-o pqcore-engine" python3 scripts/ci/measure_budget.py --platform host_sim --update-baseline` then without `--update-baseline` | 44 measured operations, worst ML-DSA-87 keygen 291,304 B, `expected_over_budget: []`, re-check PASS |
| measure-budget | `python3 scripts/ci/measure_budget.py --platform qemu_riscv64` | re-run against the recorded baseline: PASS (119 operations, all status 0, max 40,312 B HQC-256 encaps) |
| boot-matrix | `python3 scripts/ci/boot_matrix.py --all` | all four platforms PASS on `main`; RV32 stack high-water 45,844 B (`0xB314`), RV64 43,160 B (`0xA898`) |
| protocol-conformance | `python3 scripts/ci/protocol_conformance.py --rv32 --self-test` | re-run on `main`: host and RV32 identical, comparator self-test run, PASS |
| attestation-e2e | `python3 scripts/ci/attestation_e2e.py` | re-run on `main`: independent LMS verify code=0, measurement matches the ELF-extracted image, PASS |
| measure-budget | `python3 scripts/ci/measure_budget.py --platform qemu_riscv32 --update-baseline` | 123 measured operations, all status 0, 0 over budget (max 39,844 B HQC-256 encaps); baseline recorded |
| measure-budget | `python3 scripts/ci/measure_budget.py --platform qemu_riscv64 --update-baseline` | 119 measured operations, all status 0, 0 over budget (max 40,312 B HQC-256 encaps); baseline recorded |
| measure-budget | `python3 scripts/ci/measure_budget.py --platform qemu_riscv32` | re-run against the recorded baseline: PASS (the comparison path) |
| measure-budget | `python3 scripts/ci/measure_budget.py --self-test` | PASS (8 cases: new over-budget, growth, exact limit, stale over-budget, unknown op, unmeasured op) |

The `verilator-cosim` validation first hit a pre-existing host-suite failure
(`tests/unit/test_key_service.cpp` used key kind `7` while calling it a shared
secret; `7` is ML-KEM-1024, the shared secret is `4`). The tree carries the
one-line correction (`KeyKind::kSharedSecret`); the suite passes with 0 failures. No check was removed or weakened.

The host measurement runs used `MAKEFLAGS="-o pqcore-engine"` while the
PQCore sibling was busy with its own gate; `pqcore-engine` itself was later
run plainly by the live-pqcore job. Everything else above ran the plain
target. Validation was done on `main` with PQCore `main` (re-verified 2026-12-30).

