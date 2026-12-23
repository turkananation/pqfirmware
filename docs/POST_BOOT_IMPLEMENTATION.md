# Post-boot implementation record

Status: host simulation and qemu bring-up only. No hardware has been tested and
no compliance claim exists. This file records the eight-item work package in
priority order with the exact command, observed result and honest limits.

| # | Item | Status |
| ---: | --- | --- |
| 1 | Real secure boot on RV32 | **partial** - SHA3-256 verified at boot; ML-DSA-65 verify exceeds the 64 KiB stack budget (blocked in pqcore's ML-DSA verify) |
| 2 | Traps and interrupts on RV32 | **complete** |
| 3 | Persistent state and key storage | **complete** (host-tested module) |
| 4 | Entropy and DRBG | **complete** |
| 5 | Measured-boot attestation | not started |
| 6 | A/B update with anti-rollback | not started |
| 7 | Transport and command protocol | not started |
| 8 | Lifecycle and debug lockdown | not started |

## 1. Real secure boot on RV32 - partial (stack-budget blocker)

### What was built

| File | Purpose |
| --- | --- |
| `rust/pqcore_rv32_shim/Cargo.toml`, `src/lib.rs` | `no_std` staticlib over `pqcore-hash` + `pqcore-mldsa` exposing `pqfw_rv32_sha3_256` and `pqfw_rv32_mldsa65_verify` |
| `bsp/qemu_riscv32/pqcore_rv32_engine.hpp/.cpp` | partial `PqcoreEngineApi` table bound to those two functions; all other members null |
| `bsp/qemu_riscv32/signed_test_image.hpp` | ML-DSA-65 public key and a signed boot image (64-byte payload, detached 3309-byte signature) |
| `include/pqfw/boot/signed_image.hpp`, `src/boot/signed_image.cpp` | one-call `ImageVerifier` policy over the injected engine |
| `src/app/main_loop.cpp` | `pqfw_app_verify_image` C entry (app owns boot policy, BSP owns the table) |
| `tests/unit/test_rv32_secure_boot.cpp` | re-verifies the embedded vector with the host PQCore engine; null and hash-only tables fail closed; wrong SKU, flipped payload and flipped signature are rejected |
| `Makefile.pqfw` | builds the shim with `cargo --target riscv32imac-unknown-none-elf`, links it into the RV32 image, adds `-march=rv32imac_zicsr` |

The full `pqcore-ffi` cannot be used on RV32: it depends on the std platform and
fails to compile for `riscv32imac-unknown-none-elf` (`#[panic_handler]` missing,
hundreds of `std` errors). The shim links only the portable no_std crates needed
for SHA3-256 and ML-DSA-65 verify: `pqcore-hash`, `pqcore-mldsa` and their
transitive `pqcore-types`, `pqcore-ct`, `pqcore-secret` dependencies.

### Commands and observed results

```sh
make -f Makefile.pqfw firmware-riscv32
make -f Makefile.pqfw run-firmware-riscv32
```

Observed (64 KiB normative stack, qemu exit 0):

```text
secure boot: SHA3-256 image hash
secure boot: HASH PASS, ML-DSA-65 UNAVAILABLE (64 KiB stack)
secure boot tamper check: PASS (rejected)
secure boot fail-closed: PASS (null engine refused)
...
stack high-water: 0x000018c4 of 65536 bytes
```

The full ML-DSA-65 verification was measured with the same image and a
temporary 256 KiB stack: it succeeds (`secure boot: PASS (SHA3-256 +
ML-DSA-65)`) with a painted-stack high-water of `0x1D114` = 119,060 bytes
(116 KiB). At the normative 64 KiB budget it cannot complete.

Host side (`make -f Makefile.pqfw test-pqcore`) verifies the exact embedded
vector with the real PQCore C ABI: PASS.

### Limit / blocker

ML-DSA verify in `pqcore-mldsa` allocates a full `MAX_MATRIX` (56 polynomials
for the largest parameter set), `t1`, `z`, `hint`, `z_hat`, `t1_hat` and `w1` on
the stack - about 116 KiB on RV32 regardless of the selected parameter set. This
is owned by the pqcore ML-DSA implementation, not by firmware, and pqfirmware
does not re-implement it. Within the 64 KiB budget the RV32 boot verifies the
SHA3-256 image hash and refuses to claim the signature check; it never accepts
an unverified image.

## 2. Traps and interrupts on RV32 - complete

### What was built

| File | Purpose |
| --- | --- |
| `include/pqfw/fault/trap_router.hpp`, `src/fault/trap_router.cpp` | architecture-independent trap classification (timer tick, service call, `FaultCode`) |
| `bsp/qemu_riscv32/traps.hpp/.cpp` | `mtvec` entry (`__attribute__((interrupt("machine")))`), CLINT `mtime`/`mtimecmp`, windowed watchdog, trap statistics |
| `src/app/main_loop.cpp` | `pqfw_app_trap_dispatch`: routes faults through `FaultHandler` with a CFI token chain |
| `tests/unit/test_trap_router.cpp` | exception/interrupt cause mapping, service call, unknown causes, stripped-cause contract |

### Commands and observed results

```sh
make -f Makefile.pqfw run-firmware-riscv32
```

Observed (qemu exit 0):

```text
traps: ticks=0x00000009 timer_irq=0x00000009 kicks=0x00000001 early_refused=0x00000001 expiries=0x00000001 ecall=0x00000001 faults=0x00000001
traps: PASS
```

The timer interrupt runs nine times, a too-early watchdog kick is refused, a
starved window is reported once, an `ecall` is treated as a service call, and
an illegal instruction is routed through `FaultHandler` (zeroize-and-reset
response, then a bring-up recovery).

### Limits

qemu `virt` has no watchdog device: the window is enforced on the CLINT tick.
One hart, no nesting policy beyond hardware MIE clearing, no RTOS. The
bring-up responder counts the zeroize/reset request instead of halting qemu;
the production fail-closed responder is the existing application policy tested
on the host. Interrupt latency is not measured.

## 3. Persistent state and key storage - complete (host-tested module)

### What was built

| File | Purpose |
| --- | --- |
| `include/pqfw/crypto/nvm_journal.hpp`, `src/crypto/nvm_journal.cpp` | two-slot authenticated NVM journal, reserve-before-sign, OTP block floor, move-only `ReservationToken`, crash recovery |
| `tests/unit/test_nvm_journal.cpp` | reserve/commit, reservation burn, torn-slot recovery, power-loss injection, OTP floor rollback, key-slot binding, coexistence with `LmsStateStore` |

The record is 384 bytes: magic/version/flags/generation/index/reserved/auth
length, a 320-byte auth path (h=10, n=32), a 32-byte MAC and CRC-32C. The MAC key
is a `KeySlotTable` handle and the journal refuses a free, retired or unknown
slot. The OTP floor is a bitfield (`kFloorBlockSize = 1024` leaves) burned one
bit per block; provisioning and commits advance it and any journal index below
the floor is rejected as `kRollback`. A torn or uncommitted reservation is
always burned, never reused.

### Command and observed result

```sh
make -f Makefile.pqfw test
# pqfw layered host tests: 3585 checks, 0 failures
# RESULT: PASS
```

The power-loss test fails the NVM decorator at each mutating operation of a
reserve/commit sequence and then reboots a fresh journal on the same store;
every issued leaf remains unusable afterwards and the next token is at least
`issued + 1`.

### Limits

The test MAC is a deterministic keyed hash, explicitly not cryptographic:
production must bind PQCore HMAC-SHA-256, which the current C ABI does not
expose, so the production binding fails closed until it exists. `SimNvm` and
`SimOtp` are memory models, not flash or fuses; the journal is not yet wired
into the RV32 image. `LmsStateStore` keeps its own record region; the journal
supersedes its durability role rather than replacing its API.

## 4. Entropy and DRBG - complete

### What was built

| File | Purpose |
| --- | --- |
| `include/pqfw/crypto/drbg_manager.hpp`, `src/crypto/drbg_manager.cpp` | entropy-source declaration, module-bound DRBG instantiation, reseed window, fail-closed latch |
| `bsp/qemu_riscv32/qemu_test_entropy.hpp` | deterministic seeded test source for qemu (not an RNG, not a fallback) |
| `src/app/main_loop.cpp` | `pqfw_app_entropy_check`: BSP source in, policy in app |
| `tests/unit/test_drbg.cpp` | unhealthy source, lying source, missing engine, instantiate failure, random failure, reseed policy, deterministic qemu source |

`DrbgManager::initialize` draws 48 raw bytes through `EntropyManager`, calls
`pqcore_module_declare_entropy_source(class, assessed_bits)` and
`pqcore_module_instantiate_drbg`, and latches on any failure. `generate`
reseeds before the draw when `kReseedInterval` (64) requests have elapsed or a
reseed was requested. Health policy stays in pqcore-entropy: firmware only
reads `IEntropy::health()` and refuses when it is not `kReady`.

### Commands and observed results

```sh
make -f Makefile.pqfw test            # 3585 checks, 0 failures
make -f Makefile.pqfw run-firmware-riscv32
```

Observed on RV32 (qemu exit 0):

```text
entropy: test source OK, DRBG fail-closed: PASS
```

The RV32 engine table has no DRBG entry point, so the manager must latch rather
than invent randomness; that fail-closed path is exercised on the target.

### Limits

`pqcore-entropy` is a Rust crate and is not linked into the firmware; its
health-test verdict reaches firmware only through `hal::IEntropy::health()`.
Reseeding is a re-instantiation through the module boundary because the mirrored
ABI has no separate reseed call. The qemu source is deterministic test data.
