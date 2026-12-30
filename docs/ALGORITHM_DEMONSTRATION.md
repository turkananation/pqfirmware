# Algorithm demonstration matrix (host and qemu)

Status: measured and updated on 2026-12-30 (authoritative baselines generated
2026-12-27 in `scripts/ci/stack_budget.json`; fresh RV32/RV64 qemu verification
2026-12-30). Host simulation and qemu only. No hardware, timing, power,
side-channel or certification claim is made, and qemu is not the PQForge
device.

This document records, operation by operation, what the PQCore C ABI
(`pqcore.h`, ABI version 1) actually does when it runs, and what the RV32IMAC
and RV64GC qemu images actually link. Every row is an observed result from a
run, never an inference: the exact commands, toolchain versions and qemu
versions are below.

The earlier 2026-12-23 matrix is superseded by the current results below. The
2026-12-27 PQCore workspace/stack reductions moved FN-DSA keygen and ML-KEM
keygen/encaps/decaps onto caller-owned workspaces leased from static BSS in
the RV shim (no heap), lowered ML-DSA/SLH-DSA/HQC stack frames, and brought
every measured qemu operation under the locked 64 KiB budget. The qemu RV32 and
RV64 declared budgets are again 65,536 B.

## 1. Scope

1. **Host simulation, full PQCore engine** (`libpqcore_ffi.a`): 44 measured
   rows covering ML-DSA 44/65/87 keygen/sign/verify and tamper checks, ML-KEM
   512/768/1024 keygen/encaps/decaps and tamper checks, SLH-DSA-SHA2-128f
   keygen/sign/verify and tamper checks, SHA-256, SHA3-256, random bytes,
   LMS/HSS verify, HSS public-key levels and lifecycle state/zeroize, with
   per-operation stack high-water and heap peak.
2. **Bare metal, qemu `virt` RV32IMAC and RV64GC**: the full shim operation
   matrix - 123 rows on RV32 and 119 on RV64, including all ML-DSA, ML-KEM,
   SLH-DSA (all 12 SHA2/SHAKE parameter sets plus the 128f hash variants),
   FN-DSA, HQC, hashes, SHAKE, Keccak, DRBG, random bytes, integrity check,
   LMS/HSS and HSS public-key levels - with whole-boot and per-operation stack
   measurements. Every operation is linked, bound through the engine table or
   shim extension, measured within 65,536 B, and admitted by the stack guard.
3. **Other qemu/emu targets recorded in the CI baseline JSON**:
   `qemu_arm_mps2` and `qemu_aarch64_virt` each record 117 operations, all
   within 65,536 B with no expected over-budget entries (they do not carry the
   LMS/HSS rows present on RV32/RV64).

The 64 KiB floor is normative for the firmware images. The stack budget is
per platform (ADR 0008); `config/stack_budgets.txt` and
`scripts/ci/stack_budget.json` are the authoritative declarations and measured
baselines.

## 2. Environment

| Item | Value |
| --- | --- |
| Date | 2026-12-30 |
| Host platform | Linux x86-64 (Ubuntu 24.04 userland) |
| Host compiler | `g++ (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0` |
| RISC-V compiler | `riscv64-unknown-elf-g++ (13.2.0-11ubuntu1+12) 13.2.0` |
| qemu RV32 | `qemu-system-riscv32`, QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20) |
| qemu RV64 | `qemu-system-riscv64`, QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20) |
| Rust toolchain | `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| Rust targets | `riscv32imac-unknown-none-elf`; `riscv64gc-unknown-linux-gnu` built as a `no_std` staticlib with `-C code-model=medium` (medany) |
| PQCore | `../pqcore` `main` (includes workspace refactor `9c69537`), C ABI version 1, release `libpqcore_ffi.a` |
| pqfirmware base | `main`, clean except unrelated untracked `bsp/s390x_user_pq/` |
| RV32 target | `-march=rv32imac_zicsr -mabi=ilp32`, qemu `virt`, 64 KiB normative stack |
| RV64 target | `-march=rv64gc -mabi=lp64d -mcmodel=medany`, qemu `virt`, 64 KiB normative stack |

## 3. Method

### 3.1 Host measurement harness

Files: `tests/measure/measure_pqcore.cpp`, `tests/measure/measure_heap.cpp`,
`tests/measure/measure_heap.hpp`; target `make -f Makefile.pqfw measure-pqcore`.

- The harness links the real `libpqcore_ffi.a` and brings up one operational
  module exactly like `tests/unit/pqcore_host_engine.cpp`: `module_create` ->
  `module_integrity_check` (empty image, SHA-256 of the empty string) ->
  `module_self_test` -> `module_instantiate_drbg` (48-byte deterministic test
  seed) -> `module_declare_entropy_source` (OS CSPRNG class, 256 declared bits)
  -> `module_finalize`.
- The entropy class is an integrator declaration, not an entropy assessment:
  the host runs on a real OS CSPRNG, while the DRBG seed is deterministic test
  material. pqcore refuses a TestMock declaration for key generation unless
  pqcore itself is built with its internal `test-entropy` feature, which
  `pqcore-ffi` does not forward; pqcore's own C ABI tests declare OS_CSPRNG for
  the same reason.
- All operations run on a dedicated pthread with an explicit 2 MiB mmap()ed
  stack, so the measured region is known exactly.
- **Stack high-water**: before each operation the free region from the stack
  base up to `SP - 256` is painted `0xA5` - the same pattern and
  lowest-touched-byte scan as `pqfw::fault::paint_stack` /
  `measure_stack_used`. Afterwards the first non-`0xA5` byte from the base
  gives the high-water mark. The 256-byte guard protects the x86-64 red zone
  and the current frame; the measurement resolution is therefore 256 bytes (a
  `0` means "less than 256 bytes", e.g. `module_state`).
- **Heap peak**: the allocator entry points (`malloc`, `calloc`, `realloc`,
  `free`, `posix_memalign`, `aligned_alloc`) are wrapped at link time
  (`-Wl,--wrap=...`) and counted in a separate translation unit so the
  optimizer cannot fold the counters. The per-op value is the peak in-use
  delta over the baseline taken immediately before the call. The wrap is
  validated at the start of every run by a deliberate 4096-byte allocation
  (observed as 4104 usable bytes) - so a reported `0` is a measured zero, not
  an unobserved one.
- What the heap counter does and does not see: every allocation the linked
  static objects (PQCore and the harness) request through those symbols is
  counted. Allocations made inside shared libraries (libc, libstdc++) are not
  routed through the wrap; glibc may serve large chunks from `mmap`
  internally, but the requested size is counted at the call site.
- Each operation is run once, without a warm-up round; any first-call lazy
  initialization is therefore included in the op that triggers it. The output
  is deterministic: two runs of the same binary produced identical output.

Host numbers are x86-64 indicators only and are not target numbers. The
`host_sim` platform declares 131,072 B in `config/stack_budgets.txt` but
`scripts/ci/stack_budget.json` marks `enforce_budget: false` because host_sim
is a measurement harness, not a firmware image.

### 3.2 Bare-metal measurement images

- qemu `virt` images built from the **same source lists** as the normal
  images, compiled with `-DPQFW_STACK_MEASURE` into separate object
  directories (`build-pqfw/rv32-measure`, `build-pqfw/rv64-measure`). The
  normal images use the 64 KiB declared stack budget.
- Before each measured call the free stack from `_sstack` up to the current SP
  is painted `0xA5`; afterwards the lowest modified byte gives the depth from
  `_estack`. The per-operation figure is that depth minus the depth at paint
  time, i.e. the extra stack the call consumed. A running maximum keeps the
  whole-boot figure correct even though each repaint erases the previous
  operation's deepest byte.
- The measurement images use the instrumentation linker scripts
  (`linker/qemu_riscv32_measure.ld` / `linker/qemu_riscv64_measure.ld`), which
  reserve a 512 KiB instrumentation stack while keeping `_stack_budget` at
  0x10000. This is not a platform budget: the product/normal images reserve
  exactly 64 KiB, and every measured operation now fits that 64 KiB budget.
- On the fresh 2026-12-30 runs, the normal RV32 image reached a whole-boot
  high-water of `0xB314` = 45,844 B of 65,536 B (19,692 B headroom) and the
  normal RV64 image reached `0xA898` = 43,160 B of 65,536 B (22,376 B
  headroom).
- PMP on RV32 is programmed at boot (six locked TOR entries: RWX below
  rodata, rodata read-only, RW data/bss, CSP RW/no-execute, stack RW, guard
  page no-access); the trap self-test passes in every run below.

## 4. Platform 1 - Host simulation, full PQCore engine

Command:

```sh
make -f Makefile.pqfw measure-pqcore
```

Observed: allocator wrap self-check PASS, **44 of 44 rows PASS**, `RESULT: PASS
(0 failure(s))`, exit code 0. Table quoted verbatim from the harness output:

| Algorithm | Parameter set | Operation | Service/ABI entry | Command | Observed | Out bytes | Expected bytes | Stack high-water (B) | Heap peak (B) | Heap net (B) | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SHA-256 | - | hash KAT ("abc") | SHA-256 | measure-pqcore | PASS | 32 | 32 | 888 | 0 | 0 | matches the published test vector |
| SHA-256 | - | hash (tampered input) | SHA-256 | measure-pqcore | PASS | 0 | -1 | 840 | 0 | 0 | one input byte flipped -> digest differs |
| SHA3-256 | - | hash KAT ("abc") | SHA3-256 | measure-pqcore | PASS | 32 | 32 | 1560 | 0 | 0 | matches the published test vector |
| SHA3-256 | - | hash (tampered input) | SHA3-256 | measure-pqcore | PASS | 0 | -1 | 1512 | 0 | 0 | one input byte flipped -> digest differs |
| Random bytes | - | draw 32 (twice) | pqcore_module_random_bytes | measure-pqcore | PASS | 32 | 32 | 1960 | 0 | 0 | two draws differ: yes, non-zero: yes |
| ML-DSA | 44 | keygen | pqcore_mldsa44_keygen | measure-pqcore | PASS | 3872 | 3872 | 155816 | 0 | 0 | public+secret key pair |
| ML-DSA | 44 | sign | pqcore_mldsa44_sign | measure-pqcore | PASS | 2420 | 2420 | 146376 | 0 | 0 | signature over 32-byte message, 8-byte context |
| ML-DSA | 44 | verify (round-trip) | pqcore_mldsa44_verify | measure-pqcore | PASS | 0 | -1 | 46056 | 0 | 0 | fresh signature accepted |
| ML-DSA | 44 | verify (tampered signature) | pqcore_mldsa44_verify | measure-pqcore | PASS | 0 | -1 | 39296 | 0 | 0 | corrupt last signature byte -> OUT_OF_RANGE (-3) |
| ML-DSA | 44 | verify (tampered message) | pqcore_mldsa44_verify | measure-pqcore | PASS | 0 | -1 | 46056 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| ML-DSA | 65 | keygen | pqcore_mldsa65_keygen | measure-pqcore | PASS | 5984 | 5984 | 219064 | 0 | 0 | public+secret key pair |
| ML-DSA | 65 | sign | pqcore_mldsa65_sign | measure-pqcore | PASS | 3309 | 3309 | 202616 | 0 | 0 | signature over 32-byte message, 8-byte context |
| ML-DSA | 65 | verify (round-trip) | pqcore_mldsa65_verify | measure-pqcore | PASS | 0 | -1 | 47592 | 0 | 0 | fresh signature accepted |
| ML-DSA | 65 | verify (tampered signature) | pqcore_mldsa65_verify | measure-pqcore | PASS | 0 | -1 | 40832 | 0 | 0 | corrupt last signature byte -> OUT_OF_RANGE (-3) |
| ML-DSA | 65 | verify (tampered message) | pqcore_mldsa65_verify | measure-pqcore | PASS | 0 | -1 | 47592 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| ML-DSA | 87 | keygen | pqcore_mldsa87_keygen | measure-pqcore | PASS | 7488 | 7488 | 291304 | 0 | 0 | public+secret key pair |
| ML-DSA | 87 | sign | pqcore_mldsa87_sign | measure-pqcore | PASS | 4627 | 4627 | 270216 | 0 | 0 | signature over 32-byte message, 8-byte context |
| ML-DSA | 87 | verify (round-trip) | pqcore_mldsa87_verify | measure-pqcore | PASS | 0 | -1 | 49608 | 0 | 0 | fresh signature accepted |
| ML-DSA | 87 | verify (tampered signature) | pqcore_mldsa87_verify | measure-pqcore | PASS | 0 | -1 | 42832 | 0 | 0 | corrupt last signature byte -> OUT_OF_RANGE (-3) |
| ML-DSA | 87 | verify (tampered message) | pqcore_mldsa87_verify | measure-pqcore | PASS | 0 | -1 | 49608 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| ML-KEM | 512 | keygen | pqcore_mlkem512_keygen | measure-pqcore | PASS | 2432 | 2432 | 35128 | 0 | 0 | encapsulation+decapsulation key pair |
| ML-KEM | 512 | encaps | pqcore_mlkem512_encaps | measure-pqcore | PASS | 800 | 800 | 14520 | 0 | 0 | ciphertext + 32-byte shared secret |
| ML-KEM | 512 | decaps (round-trip) | pqcore_mlkem512_decaps | measure-pqcore | PASS | 0 | -1 | 22136 | 0 | 0 | shared secret matches encaps |
| ML-KEM | 512 | decaps (tampered ciphertext) | pqcore_mlkem512_decaps | measure-pqcore | PASS | 0 | -1 | 22136 | 0 | 0 | implicit rejection: call OK, shared secret differs |
| ML-KEM | 768 | keygen | pqcore_mlkem768_keygen | measure-pqcore | PASS | 3584 | 3584 | 42296 | 0 | 0 | encapsulation+decapsulation key pair |
| ML-KEM | 768 | encaps | pqcore_mlkem768_encaps | measure-pqcore | PASS | 1120 | 1120 | 16824 | 0 | 0 | ciphertext + 32-byte shared secret |
| ML-KEM | 768 | decaps (round-trip) | pqcore_mlkem768_decaps | measure-pqcore | PASS | 0 | -1 | 23224 | 0 | 0 | shared secret matches encaps |
| ML-KEM | 768 | decaps (tampered ciphertext) | pqcore_mlkem768_decaps | measure-pqcore | PASS | 0 | -1 | 23224 | 0 | 0 | implicit rejection: call OK, shared secret differs |
| ML-KEM | 1024 | keygen | pqcore_mlkem1024_keygen | measure-pqcore | PASS | 4736 | 4736 | 49784 | 0 | 0 | encapsulation+decapsulation key pair |
| ML-KEM | 1024 | encaps | pqcore_mlkem1024_encaps | measure-pqcore | PASS | 1600 | 1600 | 20088 | 0 | 0 | ciphertext + 32-byte shared secret |
| ML-KEM | 1024 | decaps (round-trip) | pqcore_mlkem1024_decaps | measure-pqcore | PASS | 0 | -1 | 24472 | 0 | 0 | shared secret matches encaps |
| ML-KEM | 1024 | decaps (tampered ciphertext) | pqcore_mlkem1024_decaps | measure-pqcore | PASS | 0 | -1 | 24472 | 0 | 0 | implicit rejection: call OK, shared secret differs |
| SLH-DSA | SHA2-128f | keygen | pqcore_slhdsa128f_keygen | measure-pqcore | PASS | 96 | 96 | 81176 | 0 | 0 | public+secret key pair |
| SLH-DSA | SHA2-128f | sign | pqcore_slhdsa128f_sign | measure-pqcore | PASS | 17088 | 17088 | 98040 | 0 | 0 | signature over 32-byte message, 8-byte context |
| SLH-DSA | SHA2-128f | verify (round-trip) | pqcore_slhdsa128f_verify | measure-pqcore | PASS | 0 | -1 | 23384 | 0 | 0 | fresh signature accepted |
| SLH-DSA | SHA2-128f | verify (tampered signature) | pqcore_slhdsa128f_verify | measure-pqcore | PASS | 0 | -1 | 23384 | 0 | 0 | corrupt last signature byte -> AUTHENTICATION_FAILED (-11) |
| SLH-DSA | SHA2-128f | verify (tampered message) | pqcore_slhdsa128f_verify | measure-pqcore | PASS | 0 | -1 | 23384 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| LMS | h=10, LM-OTS w=8 | verify (embedded signed image) | pqcore_lms_verify | measure-pqcore | PASS | 0 | -1 | 12824 | 0 | 0 | vector accepted |
| LMS | h=10, LM-OTS w=8 | verify (tampered signature) | pqcore_lms_verify | measure-pqcore | PASS | 0 | -1 | 12776 | 0 | 0 | corrupt signature byte -> AUTHENTICATION_FAILED (-11) |
| HSS | 2 levels, h=5 | verify (embedded signed image) | pqcore_hss_verify | measure-pqcore | PASS | 0 | -1 | 12936 | 0 | 0 | vector accepted |
| HSS | 2 levels, h=5 | verify (tampered signature) | pqcore_hss_verify | measure-pqcore | PASS | 0 | -1 | 12888 | 0 | 0 | corrupt signature byte -> AUTHENTICATION_FAILED (-11) |
| HSS | - | public key levels | pqcore_hss_public_key_levels | measure-pqcore | PASS | 2 | 2 | 0 | 0 | 0 | two-level HSS key |
| Lifecycle | - | module state | pqcore_module_state | measure-pqcore | PASS | 2 | 2 | 0 | 0 | 0 | operational before zeroize |
| Lifecycle | - | module zeroize | pqcore_module_zeroize | measure-pqcore | PASS | 0 | -1 | 0 | 0 | 0 | secrets zeroized before destroy |

Reading of the host table:

- `Out bytes` is the ABI's `service_out.written`: keygen reports
  `public key + secret key` (e.g. 3872 = 1312 + 2560), encaps reports
  `ciphertext + shared secret` (e.g. 800 = 768 + 32), sign reports the
  signature, hashes the digest, random bytes the drawn length, decaps/verify 0.
- **Every one of the 44 rows measured heap peak 0 and heap net 0** with the
  wrap validated in the same run.
- Largest host stack: ML-DSA-87 keygen 291,304 B; ML-DSA-87 sign 270,216 B;
  ML-DSA-87 verify 49,608 B. SLH-DSA-128f keygen is 81,176 B and sign
  98,040 B. ML-KEM-1024 keygen is 49,784 B. Host numbers are x86-64
  indications, not RV32/RV64 measurements.
- ML-DSA signature corruption is rejected as `OUT_OF_RANGE` (encoding check)
  while message corruption reaches the math and returns
  `AUTHENTICATION_FAILED`; both are recorded. ML-KEM decapsulation of a
  tampered ciphertext returns OK with a different shared secret (implicit
  rejection, as the standard requires).
- The embedded LMS/HSS vectors are the same signed images the RV32 secure boot
  uses (`bsp/qemu_riscv32/signed_test_image_lms.hpp`), verified here through
  the host engine's `pqcore_lms_verify` / `pqcore_hss_verify`.
- Lifecycle/utility entries exercised during bring-up, outside the table:
  `module_create`, `module_integrity_check`, `module_self_test`,
  `module_instantiate_drbg`, `module_declare_entropy_source`, `module_finalize`,
  `module_destroy`; plus `module_state` and `module_zeroize` in the table.
  `module_reseed`, `module_last_error` and `module_integrity_check_embedded`
  are lifecycle/utility entries and are not exercised here.

## 5. Platform 2 - qemu `virt`, RV32IMAC

Commands:

```sh
make -f Makefile.pqfw run-firmware-riscv32-measure   # instrumented image
make -f Makefile.pqfw run-firmware-riscv32           # normal image
```

which expand to:

```sh
qemu-system-riscv32 -machine virt -bios none -kernel build-pqfw/rv32-measure/pqfw_firmware_rv32_measure.elf -nographic
qemu-system-riscv32 -machine virt -bios none -kernel build-pqfw/rv32/pqfw_firmware_rv32.elf -nographic
```

Observed UART output of the fresh 2026-12-30 measurement image (qemu exit
code 0), boot portion; the per-operation shim matrix that follows on the same
run is summarised in section 10.4:

```text
PQFirmware M1: RV32IMAC on qemu-system-riscv32 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
stack op SHA3-256 (64 B): 0x000005e4 bytes (depth 0x00001474)
secure boot: SHA3-256 + LMS (RV32 stack budget)
stack op LMS verify: 0x00004378 bytes (depth 0x00005208)
secure boot: PASS (SHA3-256 + LMS)
stack op HSS verify: 0x000043c8 bytes (depth 0x00005258)
secure boot: PASS (SHA3-256 + HSS)
stack op ML-DSA-65 verify: 0x00003c14 bytes (depth 0x00004aa4)
secure boot: PASS (ML-DSA-65)
stack op ML-DSA-65 verify (tampered): 0x00000974 bytes (depth 0x00001804)
secure boot ML-DSA tamper check: PASS (rejected)
stack op LMS verify (tampered payload): 0x00000974 bytes (depth 0x00001804)
secure boot tamper check: PASS (rejected)
stack op LMS verify (bad signature): 0x00004378 bytes (depth 0x00005208)
secure boot signature check: PASS (rejected)
stack op LMS verify (null engine): 0x00000588 bytes (depth 0x00001418)
secure boot fail-closed: PASS (null engine refused)
entropy: test source OK, DRBG operational: PASS
measure: shim operation matrix
```

The normal image prints `boot: PASS` and `stack high-water: 0x0000b314 of
65536 bytes` (45,844 B, 19,692 B headroom). The fresh boot rows and the
recorded 123-row matrix agree with `scripts/ci/stack_budget.json`.

### 5.1 RV32IMAC linked operations

`Size` is the algorithm output size: signature, ciphertext/digest or n/a. Heap
is `none` for the whole image: `linker/qemu_riscv32.ld` asserts that `malloc`,
`operator new` and `operator delete` are not defined.

| Algorithm | Parameter set | Operation | Service/ABI entry | Command | Observed | Size (B) | Per-op stack high-water (B) | Heap | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SHA3-256 | - | hash (64-byte input) | `pqcore_module_sha3_256` | run-firmware-riscv32-measure | PASS | 32 (digest) | 1,508 (0x5E4) | none | secure-boot SHA3-256 hash row |
| ML-DSA | 65 | verify (signed image) | `pqcore_mldsa65_verify` | run-firmware-riscv32-measure | PASS | 3,309 (signature) | 15,380 (0x3C14) | none | within the 64 KiB budget; whole-boot high-water 45,844 (0xB314) |
| ML-DSA | 65 | verify (tampered image) | `pqcore_mldsa65_verify` | run-firmware-riscv32-measure | PASS (rejected) | 3,309 | 2,420 (0x974) | none | boot path rejects at the SHA3-256 payload comparison; the matrix tampered-verify row measures 7,456 B |
| LMS | h=10, embedded vector | verify (signed image) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS | 1,452 (signature) | 17,272 (0x4378) | none | hash-based alternative |
| HSS | 2 levels, h=5 | verify (signed image) | `pqcore_hss_verify`; levels via `pqcore_hss_public_key_levels` | run-firmware-riscv32-measure | PASS | 2,644 (signature) | 17,352 (0x43C8) | none | levels parse is inside this row |
| LMS | h=10 | verify (tampered payload) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS (rejected) | 1,452 | 2,420 (0x974) | none | rejected at the hash comparison |
| LMS | h=10 | verify (bad signature) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS (rejected) | 1,452 | 17,272 (0x4378) | none | rejected by the LMS check itself |
| LMS | h=10 | verify (null engine table) | fail-closed path | run-firmware-riscv32-measure | PASS (refused) | n/a | 1,416 (0x588) | none | all-null engine table must refuse |
| - | - | whole boot (normal image) | - | run-firmware-riscv32 | PASS | - | 45,844 (0xB314) | none | 19,692 B headroom of 65,536; includes selftests, secure boot, PMP and DRBG check |

The RV32 secure boot also links a test-only LMS signer
(`pqfw_rv32_lms_test_sign`, h=5 / LM-OTS w=8 bring-up parameter set) used by
the UART transport to sign a quote and verify it on target. It is not part of
the PQCore C ABI matrix and is not separately measured here.

### 5.2 RV32IMAC not linked

No operation is unlinked: the RV32IMAC image links the `no_std` shim with
every `PqcoreEngineApi` entry exported and bound, including the experimental,
non-approved FN-DSA and HQC entries. The four hash extensions that are not in
`PqcoreEngineApi` (`pqfw_shim_sha384`, `pqfw_shim_sha512`,
`pqfw_shim_sha3_384`, `pqfw_shim_sha3_512`) are also retained in the
measurement image. All 123 measured rows return status `0x00000000` within
the 64 KiB budget; no row is refused or over budget.

## 6. Platform 3 - qemu `virt`, RV64GC

Commands:

```sh
make -f Makefile.pqfw run-firmware-riscv64-measure
make -f Makefile.pqfw run-firmware-riscv64
```

which expand to:

```sh
qemu-system-riscv64 -machine virt -bios none -kernel build-pqfw/rv64-measure/pqfw_firmware_rv64_measure.elf -nographic
qemu-system-riscv64 -machine virt -bios none -kernel build-pqfw/rv64/pqfw_firmware_rv64_measure.elf -nographic
```

Observed UART output of the fresh 2026-12-30 normal image (qemu exit code 0,
selected boot lines; selftests for all 29 PQ operations pass with
`summary pass=0x0000001d fail=0x00000000 skip=0x00000002`):

```text
PQFirmware M1: RV64GC on qemu-system-riscv64 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
secure boot: SHA3-256 + LMS (RV64)
secure boot: PASS (SHA3-256 + LMS)
secure boot: PASS (SHA3-256 + HSS)
secure boot: PASS (ML-DSA-65)
entropy: test source OK, DRBG operational: PASS
boot: PASS
stack high-water: 0x0000a898 of 0x00010000 bytes
```

Whole boot: **43,160 B** (`0xA898`) of 65,536 B - 22,376 B headroom. The
measurement image's boot rows measure LMS verify 17,872 B (`0x45D0`), HSS
verify 18,016 B (`0x4660`) and ML-DSA-65 verify 15,704 B (`0x3D58`). On the
fresh 2026-12-30 RV64 measurement run all 119 matrix rows printed status
`0x00000000` and the image ended with `measure: DONE`. Per-operation figures
and verdicts are in section 10.4.

## 7. What is demonstrated where

| Algorithm | Parameter set | Host (full engine, 44-row harness) | RV32IMAC (qemu) | RV64GC (qemu) |
| --- | --- | --- | --- | --- |
| ML-DSA | 44, 65, 87 | PASS: keygen, sign, verify, tampered message/signature | PASS: all keygen/sign/verify/tampered rows within 64 KiB | PASS: all keygen/sign/verify/tampered rows within 64 KiB |
| ML-KEM | 512, 768, 1024 | PASS: keygen, encaps, decaps, tampered ciphertext | PASS: keygen/encaps/decaps/tampered/export_public | PASS: keygen/encaps/decaps/tampered/export_public |
| SLH-DSA | SHA2 and SHAKE, all 12 sets | PASS for SHA2-128f rows in harness | PASS: all keygen/sign/verify/tampered rows plus 128f hash_sign/hash_verify | PASS: all keygen/sign/verify/tampered rows plus 128f hash_sign/hash_verify |
| FN-DSA (experimental, non-approved) | 512, 1024 | not in host harness | PASS: keygen/sign/verify/tampered via authoritative C ABI | PASS: keygen/sign/verify/tampered via authoritative C ABI |
| HQC (experimental, non-approved) | 128, 192, 256 | not in host harness | PASS: keygen/encaps/decaps/tampered via authoritative C ABI | PASS: keygen/encaps/decaps/tampered via authoritative C ABI |
| SHA-256, SHA3-256, random, integrity | - | PASS for SHA-256/SHA3-256/random rows | PASS | PASS |
| SHA-384, SHA-512, SHA3-384, SHA3-512, SHAKE128/256, Keccak | - | not in host harness | PASS (only hash extensions are shim-only exports) | PASS |
| HMAC_DRBG | instantiate/reseed/set callback | exercised at harness bring-up | PASS | PASS |
| LMS | h=10 vector / h=5 bring-up | PASS | PASS | PASS |
| HSS | 2-level vector / levels | PASS | PASS | PASS |
| Lifecycle | module state/zeroize | PASS | not measured in shim matrix | not measured in shim matrix |

Classification and counts:

- **Authoritative engine table**: `PqcoreEngineApi` in
  `include/pqfw/abi/pqcore_ffi.hpp` has 97 function entries and
  `bsp/common/pqcore_shim_engine.cpp` binds all 97 to the shim. That includes
  the authoritative C ABI exports for FN-DSA
  (`pqcore_fndsa512_*`, `pqcore_fndsa1024_*`) and HQC
  (`pqcore_hqc128_*`, `pqcore_hqc192_*`, `pqcore_hqc256_*`). They are
  experimental, non-approved algorithms: they are reachable through the table
  but every shim service result carries indicator 1 (non-approved) and this
  document never describes them as approved.
- **Shim-only extensions**: only `pqfw_shim_sha384`, `pqfw_shim_sha512`,
  `pqfw_shim_sha3_384` and `pqfw_shim_sha3_512` are shim exports with no
  `PqcoreEngineApi` slot; they are measured in the matrix as `shim only` and
  are also marked non-approved.
- **Host**: 44 of 44 measured rows PASS; heap peak 0 and net 0 on all of
  them; worst stack ML-DSA-87 keygen 291,304 B (x86-64 indicator only).
- **RV32IMAC**: 123 measured rows, all status `0x00000000`, max 39,844 B
  (HQC-256 encaps), normal whole-boot high-water 45,844 B of 65,536 B.
- **RV64GC**: 119 measured rows, all status `0x00000000`, max 40,312 B
  (HQC-256 encaps), normal whole-boot high-water 43,160 B of 65,536 B.
- **ARM MPS2 / AArch64 virt**: 117 measured rows each in
  `scripts/ci/stack_budget.json`, all status 0, max 39,892 B / 40,344 B
  (HQC-256 encaps), declared budgets 65,536 B with `expected_over_budget: []`.
  They lack the LMS/HSS rows relative to RV64.

### 7.1 Over-budget operations

None. Every measured operation on `qemu_riscv32`, `qemu_riscv64`,
`qemu_arm_mps2` and `qemu_aarch64_virt` fits the 64 KiB declared budget.
The gated primitive is the guard need table in `rust/pqcore_rv32_shim/src/stack.rs`:
need = measured max + 2,048 B, rounded up to 64 B; the guard adds its own
1,024 B margin. The largest current need is HQC-256 encaps: 41,920 B (RV32)
/ 42,368 B (RV64), so need + guard margin is 42,944 / 43,392 B, well under
65,536 B. Raising any platform budget is no longer needed for any measured
operation.

## 8. Observations

- **Heap**: every PQCore operation measured 0 B peak and 0 B net on the host,
  with the allocator wrap validated in-run. The bare-metal images have no heap
  at all - their linker scripts assert that `malloc`, `operator new` and
  `operator delete` are undefined.
- **Sizes** observed (`service_out.written`) match the ABI constants exactly:
  ML-DSA signatures 2420/3309/4627; ML-KEM ciphertexts 768/1088/1568 (plus
  32-byte shared secret); SLH-DSA signature 17,088; keygen reports `pk + sk`
  and encaps `ct + ss`.
- **Tamper behaviour**: ML-DSA rejects a corrupted signature encoding with
  `OUT_OF_RANGE (-3)` and a corrupted message with `AUTHENTICATION_FAILED
  (-11)`; ML-KEM decapsulation of a corrupted ciphertext returns OK with a
  different shared secret (implicit rejection); SLH-DSA and LMS/HSS return
  `AUTHENTICATION_FAILED`; HQC uses implicit rejection.
- **Largest measured stacks**: host ML-DSA-87 keygen 291,304 B; bare metal
  HQC-256 encaps 39,844 B (RV32) / 40,312 B (RV64). The largest FN-DSA
  operation is FN-DSA-1024 keygen 28,148 B (RV32) / 28,720 B (RV64) and
  FN-DSA-1024 sign 29,180 B (RV32) / 26,168 B (RV64); the largest ML-DSA
  verify is 16,276 B (RV32) / 16,520 B (RV64). Whole boot is 45,844 B (RV32
  normal) and 43,160 B (RV64 normal) of 65,536 B.
- **Static BSS workspaces**: FN-DSA keygen (`KeygenWorkspace`) and ML-KEM
  keygen/encaps/decaps (`MlKemKeygenWorkspace`, `MlKemEncapsWorkspace`,
  `MlKemDecapsWorkspace`) are caller-owned workspaces leased from static BSS
  in the RV shim, with fail-closed leases and zeroization on release. No heap
  is used; the `.bss`/SCRATCH footprint is documented in `MEMORY_MAP.md`.
- **Repeatability**: host output identical across two runs of the same binary.
  The deterministic test entropy makes the measured operations reproducible
  byte for byte; the baseline JSON records the maximum across recorded runs.

## 9. Regression gates kept green

Current evidence recorded for the 2026-12-27 baselines and 2026-12-30
re-verification:

| Command | Observed |
| --- | --- |
| `make -f Makefile.pqfw test-pqcore` | `pqfw layered host tests: 5654 checks, 0 failures` / `RESULT: PASS` |
| `python3 scripts/gen_stack_budget.py --check` | PASS (config table, generated header and linker scripts consistent) |
| `cargo test -p pqcore-fndsa --release` (in `../pqcore`) | 59 unit, 7 api, 10 kat and 11 validation tests passed, 0 failed |
| `make -f Makefile.pqfw run-firmware-riscv32` | boot PASS, qemu exit 0, stack high-water `0x0000b314` = 45,844 B of 65,536 B |
| `make -f Makefile.pqfw run-firmware-riscv32-measure` | baseline 123 rows, all status `0x00000000`, qemu exit 0; fresh 2026-12-30 rerun verified the boot rows and matrix rows |
| `make -f Makefile.pqfw run-firmware-riscv64` | boot PASS, qemu exit 0, stack high-water `0x0000a898` = 43,160 B of 65,536 B |
| `make -f Makefile.pqfw run-firmware-riscv64-measure` | 119 rows, all status `0x00000000`, `measure: DONE`, qemu exit 0 |

The per-platform baselines and expected over-budget lists live in
`scripts/ci/stack_budget.json`; `scripts/ci/measure_budget.py` enforces
growth against those baselines and enforces the declared budget on the qemu
platforms (`enforce_budget: true`).

## 10. PQCore shim closure matrix (RV32IMAC and RV64GC)

Status: current baseline measured 2026-12-27 from real qemu builds and
re-verified 2026-12-30 (RV64 full matrix and RV32 secure-boot rows; RV32
baseline matrix). qemu only; this is not the PQForge device and makes no
timing, power, side-channel or certification claim.

### 10.1 What changed

The freestanding RV32 and RV64 images link one `no_std` shim crate,
`rust/pqcore_rv32_shim`, built for two targets (`riscv32imac-unknown-none-elf`
and `riscv64gc`, the installed Linux-GNU target built as a `no_std` staticlib
with the medany code model). The shim links the portable PQCore crates
(`pqcore-hash`, `pqcore-drbg`, `pqcore-lms`, `pqcore-mldsa`, `pqcore-mlkem`,
`pqcore-slhdsa`, `pqcore-fndsa`, `pqcore-hqc`) and exports:

- every member of `PqcoreEngineApi` in
  `include/pqfw/abi/pqcore_ffi.hpp` (97 entries, including the authoritative
  FN-DSA and HQC exports) with the exact C symbol names, so the engine table
  binds them directly;
- four shim-only hash extensions with no `PqcoreEngineApi` slot:
  `pqfw_shim_sha384`, `pqfw_shim_sha512`, `pqfw_shim_sha3_384` and
  `pqfw_shim_sha3_512`. They are measured as `shim only` and are never
  described as approved.

The shim is a bring-up binding, not a validated module: it performs no module
lifecycle, self-tests or validation, and every service result it produces has
indicator 1 (non-approved). The C++ providers keep the fail-closed contract for
a null table or member. FN-DSA (FIPS 206 draft) and HQC (planned FIPS 207) are
experimental and non-approved even though they are present in the authoritative
engine table and marked as such.

### 10.2 Entropy callback contract

`include/pqfw/abi/pqcore_shim.h` declares the one symbol the firmware must
provide to the shim:

```c
int pqfw_entropy_fill(uint8_t* out, uint32_t len);
```

- The C++ firmware owns the entropy source and implements this callback
  (`bsp/common/pqcore_shim_support.cpp`). The shim never invents randomness.
- The callback fills `out[..len]` completely and returns 0 on success,
  non-zero on failure. It must never report success with a partial fill.
- The shim binds it into HMAC_DRBG (SP 800-90A, SHA-256, from `pqcore-drbg`):
  each instantiate/reseed draws 32 bytes of entropy and a 16-byte nonce from
  the callback; firmware seed material passed to
  `pqcore_module_instantiate_drbg` is bound as personalization (at most 128
  bytes total), never as a replacement for the entropy source.
- On qemu the callback forwards the firmware's existing test entropy path
  (`bsp/qemu_riscv32/qemu_test_entropy.hpp`, a seeded xorshift stream). qemu
  models no TRNG: this is a deterministic TEST source, not a random number
  generator claim, and the outputs of the measured operations are
  reproducible because of it.
- The shim zeroizes every buffer that holds seed material, on success and on
  failure. A callback failure leaves the DRBG uninstantiated; every dependent
  operation then fails closed with `PQCORE_ENTROPY_FAILURE`.

### 10.3 Stack measurement method

The 64 KiB stack budget is a locked owner decision. It is `_stack_budget` in
the normal linker scripts and is asserted there; no product image raises it.

- The `PQFW_STACK_MEASURE` images paint the free stack `0xA5` before each
  measured call and scan for the lowest touched byte afterwards, exactly as
  before (`bsp/qemu_riscv32/boot.cpp`, `bsp/qemu_riscv64/boot.cpp`, and the
  shim's measurement harness for the algorithm matrix).
- The measurement images are linked with `linker/qemu_riscv32_measure.ld` /
  `linker/qemu_riscv64_measure.ld`, which reserve a 512 KiB *instrumentation*
  stack while keeping `_stack_budget` at 0x10000. This is instrumentation, not
  the firmware budget: the product/normal images use the normal scripts. Every
  current operation fits the 64 KiB budget, and every shim entry point checks
  its guard need against the available stack and declared budget before
  running algorithm code (see 10.5).
- Host figures are x86-64 indications only and are not RV32/RV64 numbers.

### 10.4 Per-operation matrix

Commands: `make -f Makefile.pqfw run-firmware-riscv32-measure` and
`make -f Makefile.pqfw run-firmware-riscv64-measure`. `Linked` says whether
the entry is bound in the engine table (`table`) or is only a shim export
with no C ABI slot (`shim only`). Stack values are the measured operation
high-water in bytes from `scripts/ci/stack_budget.json`; `Verdict` applies
the rule in 10.6. All rows returned status `0x00000000`.

The RV32 table has 123 rows, including four rows that the RV64 baseline does
not record (`LMS verify (tampered payload)`, `LMS verify (bad signature)`,
`LMS verify (null engine)` and the secure-boot `SHA3-256 (64 B)` row). RV64
has 119 rows; its absent RV32-only rows are shown as `—`.

| Algorithm | Parameter set | Operation | Linked | RV32IMAC stack (B) | RV64GC stack (B) | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| FN-DSA | 1024 | keygen | table | 28,148 | 28,720 | runs |
| FN-DSA | 1024 | sign | table | 29,180 | 26,168 | runs |
| FN-DSA | 1024 | verify | table | 16,228 | 16,520 | runs |
| FN-DSA | 1024 | verify (tampered) | table | 14,008 | 14,136 | runs |
| FN-DSA | 512 | keygen | table | 20,356 | 20,928 | runs |
| FN-DSA | 512 | sign | table | 19,964 | 18,536 | runs |
| FN-DSA | 512 | verify | table | 9,588 | 9,880 | runs |
| FN-DSA | 512 | verify (tampered) | table | 7,368 | 7,496 | runs |
| HMAC_DRBG | - | instantiate (48 B seed) | table | 1,528 | 1,840 | runs |
| HMAC_DRBG | - | reseed (32 B seed) | table | 1,448 | 1,664 | runs |
| HMAC_DRBG | - | set_entropy_callback | table | 1,576 | 1,728 | runs |
| HQC | 128 | decaps | table | 8,900 | 9,320 | runs |
| HQC | 128 | decaps (tampered) | table | 8,900 | 9,320 | runs |
| HQC | 128 | encaps | table | 14,868 | 15,336 | runs |
| HQC | 128 | keygen | table | 8,340 | 8,680 | runs |
| HQC | 192 | decaps | table | 13,444 | 13,864 | runs |
| HQC | 192 | decaps (tampered) | table | 13,444 | 13,864 | runs |
| HQC | 192 | encaps | table | 26,228 | 26,712 | runs |
| HQC | 192 | keygen | table | 12,884 | 13,224 | runs |
| HQC | 256 | decaps | table | 18,900 | 19,304 | runs |
| HQC | 256 | decaps (tampered) | table | 18,900 | 19,304 | runs |
| HQC | 256 | encaps | table | 39,844 | 40,312 | runs |
| HQC | 256 | keygen | table | 18,324 | 18,664 | runs |
| HSS | - | HSS public key levels | table | 0 | 0 | runs |
| HSS | 2 levels, h=5 | HSS verify | table | 17,352 | 18,016 | runs |
| Integrity | - | integrity check (64 B image) | table | 616 | 752 | runs |
| Keccak-f[1600] | - | permute (1 state) | table | 932 | 856 | runs |
| Keccak-f[1600] | - | permute (2 states) | table | 932 | 856 | runs |
| Keccak-f[1600] | - | permute (4 states) | table | 932 | 856 | runs |
| LMS | - | LMS verify (bad signature) | table | 17,272 | — | runs |
| LMS | - | LMS verify (null engine) | table | 1,416 | — | runs |
| LMS | - | LMS verify (tampered payload) | table | 2,420 | — | runs |
| LMS | - | LMS verify (tampered) | table | 11,896 | 12,384 | runs |
| LMS | h=10 vector | LMS verify | table | 17,272 | 17,872 | runs |
| LMS | h=5 bring-up | LMS verify (h=5) | table | 11,896 | 12,384 | runs |
| ML-DSA | 44 | keygen | table | 13,092 | 13,432 | runs |
| ML-DSA | 44 | sign | table | 13,492 | 13,848 | runs |
| ML-DSA | 44 | verify | table | 12,804 | 13,032 | runs |
| ML-DSA | 44 | verify (tampered) | table | 5,936 | 6,040 | runs |
| ML-DSA | 65 | keygen | table | 15,252 | 15,624 | runs |
| ML-DSA | 65 | sign | table | 14,996 | 15,400 | runs |
| ML-DSA | 65 | verify | table | 15,380 | 15,704 | runs |
| ML-DSA | 65 | verify (tampered) | table | 7,456 | 7,576 | runs |
| ML-DSA | 87 | keygen | table | 16,772 | 17,192 | runs |
| ML-DSA | 87 | sign | table | 15,876 | 16,312 | runs |
| ML-DSA | 87 | verify | table | 16,276 | 16,520 | runs |
| ML-DSA | 87 | verify (tampered) | table | 9,408 | 9,528 | runs |
| ML-KEM | 1024 | decaps | table | 7,956 | 8,264 | runs |
| ML-KEM | 1024 | decaps (tampered) | table | 7,956 | 8,264 | runs |
| ML-KEM | 1024 | encaps | table | 7,988 | 8,424 | runs |
| ML-KEM | 1024 | export_public | table | 952 | 1,008 | runs |
| ML-KEM | 1024 | keygen | table | 14,836 | 15,080 | runs |
| ML-KEM | 512 | decaps | table | 5,620 | 5,912 | runs |
| ML-KEM | 512 | decaps (tampered) | table | 5,620 | 5,912 | runs |
| ML-KEM | 512 | encaps | table | 5,620 | 6,040 | runs |
| ML-KEM | 512 | export_public | table | 948 | 1,000 | runs |
| ML-KEM | 512 | keygen | table | 8,692 | 8,920 | runs |
| ML-KEM | 768 | decaps | table | 6,708 | 7,016 | runs |
| ML-KEM | 768 | decaps (tampered) | table | 6,708 | 7,016 | runs |
| ML-KEM | 768 | encaps | table | 6,644 | 7,080 | runs |
| ML-KEM | 768 | export_public | table | 952 | 1,008 | runs |
| ML-KEM | 768 | keygen | table | 11,764 | 11,992 | runs |
| Random | - | random bytes (32) | table | 1,272 | 1,504 | runs |
| SHA-256 | - | hash (64 B) | table | 616 | 752 | runs |
| SHA-384 | - | hash (64 B) | shim only | 1,164 | 1,264 | runs |
| SHA-512 | - | hash (64 B) | shim only | 1,180 | 1,280 | runs |
| SHA3-256 | - | (64 B) | table | 1,508 | — | runs |
| SHA3-256 | - | hash (64 B) | table | 1,476 | 1,448 | runs |
| SHA3-384 | - | hash (64 B) | shim only | 1,508 | 1,480 | runs |
| SHA3-512 | - | hash (64 B) | shim only | 1,540 | 1,512 | runs |
| SHAKE128 | - | squeeze (64 B) | table | 1,636 | 1,592 | runs |
| SHAKE256 | - | squeeze (64 B) | table | 1,636 | 1,592 | runs |
| SLH-DSA | SHA2-128f | hash_sign | table | 11,320 | 12,112 | runs |
| SLH-DSA | SHA2-128f | hash_verify | table | 5,512 | 6,080 | runs |
| SLH-DSA | SHA2-128f | hash_verify (tampered) | table | 5,512 | 6,080 | runs |
| SLH-DSA | SHA2-128f | keygen | table | 8,232 | 8,848 | runs |
| SLH-DSA | SHA2-128f | sign | table | 11,224 | 12,032 | runs |
| SLH-DSA | SHA2-128f | verify | table | 5,400 | 5,936 | runs |
| SLH-DSA | SHA2-128f | verify (tampered) | table | 5,400 | 5,936 | runs |
| SLH-DSA | SHA2-128s | keygen | table | 9,480 | 10,288 | runs |
| SLH-DSA | SHA2-128s | sign | table | 12,456 | 13,440 | runs |
| SLH-DSA | SHA2-128s | verify | table | 5,416 | 5,968 | runs |
| SLH-DSA | SHA2-128s | verify (tampered) | table | 5,416 | 5,968 | runs |
| SLH-DSA | SHA2-192f | keygen | table | 9,052 | 9,520 | runs |
| SLH-DSA | SHA2-192f | sign | table | 11,592 | 12,256 | runs |
| SLH-DSA | SHA2-192f | verify | table | 5,720 | 6,144 | runs |
| SLH-DSA | SHA2-192f | verify (tampered) | table | 5,720 | 6,144 | runs |
| SLH-DSA | SHA2-192s | keygen | table | 10,300 | 10,960 | runs |
| SLH-DSA | SHA2-192s | sign | table | 12,824 | 13,648 | runs |
| SLH-DSA | SHA2-192s | verify | table | 5,736 | 6,160 | runs |
| SLH-DSA | SHA2-192s | verify (tampered) | table | 5,736 | 6,160 | runs |
| SLH-DSA | SHA2-256f | keygen | table | 9,276 | 9,648 | runs |
| SLH-DSA | SHA2-256f | sign | table | 11,848 | 12,544 | runs |
| SLH-DSA | SHA2-256f | verify | table | 5,720 | 6,160 | runs |
| SLH-DSA | SHA2-256f | verify (tampered) | table | 5,720 | 6,160 | runs |
| SLH-DSA | SHA2-256s | keygen | table | 10,108 | 10,608 | runs |
| SLH-DSA | SHA2-256s | sign | table | 12,680 | 13,472 | runs |
| SLH-DSA | SHA2-256s | verify | table | 5,752 | 6,192 | runs |
| SLH-DSA | SHA2-256s | verify (tampered) | table | 5,752 | 6,192 | runs |
| SLH-DSA | SHAKE-128f | keygen | table | 8,900 | 9,288 | runs |
| SLH-DSA | SHAKE-128f | sign | table | 11,876 | 12,440 | runs |
| SLH-DSA | SHAKE-128f | verify | table | 6,068 | 6,392 | runs |
| SLH-DSA | SHAKE-128f | verify (tampered) | table | 6,068 | 6,392 | runs |
| SLH-DSA | SHAKE-128s | keygen | table | 10,148 | 10,728 | runs |
| SLH-DSA | SHAKE-128s | sign | table | 13,108 | 13,864 | runs |
| SLH-DSA | SHAKE-128s | verify | table | 6,068 | 6,392 | runs |
| SLH-DSA | SHAKE-128s | verify (tampered) | table | 6,068 | 6,392 | runs |
| SLH-DSA | SHAKE-192f | keygen | table | 9,108 | 9,544 | runs |
| SLH-DSA | SHAKE-192f | sign | table | 11,924 | 12,472 | runs |
| SLH-DSA | SHAKE-192f | verify | table | 6,052 | 6,360 | runs |
| SLH-DSA | SHAKE-192f | verify (tampered) | table | 6,052 | 6,360 | runs |
| SLH-DSA | SHAKE-192s | keygen | table | 10,356 | 10,984 | runs |
| SLH-DSA | SHAKE-192s | sign | table | 13,156 | 13,864 | runs |
| SLH-DSA | SHAKE-192s | verify | table | 6,068 | 6,376 | runs |
| SLH-DSA | SHAKE-192s | verify (tampered) | table | 6,068 | 6,376 | runs |
| SLH-DSA | SHAKE-256f | keygen | table | 9,332 | 9,672 | runs |
| SLH-DSA | SHAKE-256f | sign | table | 12,180 | 12,760 | runs |
| SLH-DSA | SHAKE-256f | verify | table | 6,052 | 6,376 | runs |
| SLH-DSA | SHAKE-256f | verify (tampered) | table | 6,052 | 6,376 | runs |
| SLH-DSA | SHAKE-256s | keygen | table | 10,164 | 10,632 | runs |
| SLH-DSA | SHAKE-256s | sign | table | 13,012 | 13,688 | runs |
| SLH-DSA | SHAKE-256s | verify | table | 6,084 | 6,408 | runs |
| SLH-DSA | SHAKE-256s | verify (tampered) | table | 6,084 | 6,408 | runs |

### 10.5 Budget enforcement and verdicts

Every shim C entry point calls the stack guard first (`src/stack.rs`): it
reads the current stack pointer, computes the bytes left above `_sstack`
(capped at the 64 KiB budget) and compares them with the operation's need
table entry. The need table is derived from the measured high-water maxima in
`scripts/ci/stack_budget.json`: measured max + 2,048 B margin, rounded up to
64 B; the guard adds its own 1,024 B margin. If the need does not fit, the
entry point returns `PQCORE_UNSUPPORTED` with detail `0x53544143` ("STAC")
before running any algorithm code, and the service output is left at written
0 with the non-approved indicator. An operation whose need exceeds 65,536
bytes can never run on device, whatever the call site.

For the current baseline every need + guard margin fits 65,536 B. The largest
is HQC-256 encaps: need 41,920 B (RV32) / 42,368 B (RV64), which is
42,944 / 43,392 B including the 1,024 B guard margin.

### 10.6 Verdict

Every measured operation behaved as expected on both targets: all matrix rows
returned status 0 (roundtrips verified; tampered signatures and messages were
rejected; tampered ML-KEM and HQC ciphertexts went through implicit rejection
and produced a different shared secret). The matrix values are the measured
high-waters recorded in `scripts/ci/stack_budget.json`; the fresh 2026-12-30
RV64 rerun reproduced all 119 rows with status 0 and ended in `measure: DONE`,
and the RV32 boot rows matched the baseline.

Verdict rule: an operation *runs* only when its measured stack high-water plus
the 2,048 B need margin and the guard's 1,024 B margin is at most 65,536 B.
With that rule:

- **All 123 RV32 rows and all 119 RV64 rows run** within the 64 KiB budget.
- **No operation is over budget** on either target; no operation is refused
  on device by the stack guard.

Largest measured stacks (RV32 / RV64):

- HQC-256 encaps: **39,844 / 40,312 B**
- HQC-192 encaps: 26,228 / 26,712 B
- FN-DSA-1024 keygen: 28,148 / 28,720 B
- FN-DSA-1024 sign: 29,180 / 26,168 B
- FN-DSA-512 keygen: 20,356 / 20,928 B
- HQC-256 decaps: 18,900 / 19,304 B
- HQC-256 keygen: 18,324 / 18,664 B
- HSS verify: 17,352 / 18,016 B
- LMS verify (h=10 vector): 17,272 / 17,872 B
- ML-DSA-87 verify: 16,276 / 16,520 B

Largest operations that fit under 64 KiB now include every ML-DSA keygen/sign
(max 16,772 B keygen / 16,312 B sign RV64), SLH-DSA sign (max 13,864 B RV64),
ML-KEM (max 15,080 B keygen RV64), FN-DSA keygen/sign/verify and all HQC
operations. The 64 KiB floor is no longer a blocker for any measured operation.

Notes:

- The HSS verify row is the embedded two-level signed image from the boot
  path (the same vector the RV32 secure boot uses); the HSS level count alone
  measured 0 B on both targets, i.e. below the 64 B measurement resolution.
- The secure-boot ML-DSA-65 verify row measures 15,380 B (RV32) / 15,704 B
  (RV64), matching the per-operation matrix row; the normal whole-boot
  high-water is 45,844 B (RV32, `0xB314`) and 43,160 B (RV64, `0xA898`) of
  65,536 B. These include caller frames, unlike the per-operation matrix rows.
- FN-DSA (FIPS 206 draft) and HQC (planned FIPS 207) are experimental and
  non-approved. Their authoritative C ABI exports are bound in the engine
  table and measured here, but every service result carries the non-approved
  indicator and no service metadata or document describes them as approved.
- The baseline JSON retains `expected_over_budget: []` for every enforced
  qemu platform; growth beyond a baseline row or beyond the declared budget
  fails `scripts/ci/measure_budget.py`.
