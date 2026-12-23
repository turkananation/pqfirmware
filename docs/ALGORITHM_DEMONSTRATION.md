# Algorithm demonstration matrix (host and qemu)

Status: measured on 2026-12-23. Host simulation and qemu only. No hardware,
timing, power, side-channel or certification claim is made, and qemu is not the
PQForge device.

This document records, operation by operation, what the PQCore C ABI
(`pqcore.h`, ABI version 1) actually does when it runs, and what the RV32IMAC
and RV64GC qemu images actually link. Every row is an observed result from a
run, never an inference: the exact commands, toolchain versions and qemu
versions are below.

## 1. Scope

1. **Host simulation, full PQCore engine** (`libpqcore_ffi.a`): every algorithm
   the C ABI exposes - ML-DSA 44/65/87 keygen/sign/verify, ML-KEM 512/768/1024
   keygen/encaps/decaps, SLH-DSA-SHA2-128f keygen/sign/verify, SHA-256,
   SHA3-256, random bytes, LMS/HSS verify and HSS public-key levels - with a
   round-trip and a tamper negative check, per-operation stack high-water and
   heap peak.
2. **Bare metal, qemu `virt` RV32IMAC and RV64GC**: the same matrix for every
   operation the image actually links, with whole-boot and per-operation stack
   measurements. Operations that are not linked are reported as *not linked*
   with the exact reason.

The 64 KiB stack budget is normative for the firmware images. The host
harness has its own explicit stack and its numbers are **not** RV32 numbers.

## 2. Environment

| Item | Value |
| --- | --- |
| Date | 2026-12-23 |
| Host platform | Linux x86-64 (Ubuntu 24.04 userland) |
| Host compiler | `g++ (Ubuntu 13.3.0-6ubuntu2~24.04.2) 13.3.0` |
| RISC-V compiler | `riscv64-unknown-elf-g++ (13.2.0-11ubuntu1+12) 13.2.0` |
| qemu RV32 | `qemu-system-riscv32`, QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20) |
| qemu RV64 | `qemu-system-riscv64`, QEMU emulator version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20) |
| Rust toolchain | `cargo 1.100.0 (3acc79c0c 2026-11-05)`, `rustc 1.100.0 (0ef1bc386 2026-11-09)` |
| PQCore | `../pqcore`, C ABI version 1, release `libpqcore_ffi.a` |
| pqfirmware base commit | `5fddfb9` (`main`); the harness and the `-DPQFW_STACK_MEASURE` instrumentation described here are working-tree changes on top of it |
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

### 3.2 Bare-metal measurement images

- qemu `virt` images built from the **same source lists** as the normal
  images, compiled with `-DPQFW_STACK_MEASURE` into separate object
  directories (`build-pqfw/rv32-measure`, `build-pqfw/rv64-measure`). The
  normal images and their recorded UART output are unchanged.
- Before each measured call the free stack from `_sstack` up to the current SP
  is painted `0xA5`; afterwards the lowest modified byte gives the depth from
  `_estack`. The per-operation figure is that depth minus the depth at paint
  time, i.e. the extra stack the call consumed. A running maximum keeps the
  whole-boot figure correct even though each repaint erases the previous
  operation's deepest byte.
- The measurement call frames add a few bytes: the whole-boot figure in the
  measurement build is `0xB5C4` = 46,532 B versus `0xB5B4` = 46,516 B in the
  normal RV32 image (+16 B).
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
| ML-DSA | 44 | keygen | pqcore_mldsa44_keygen | measure-pqcore | PASS | 3872 | 3872 | 205192 | 0 | 0 | public+secret key pair |
| ML-DSA | 44 | sign | pqcore_mldsa44_sign | measure-pqcore | PASS | 2420 | 2420 | 195752 | 0 | 0 | signature over 32-byte message, 8-byte context |
| ML-DSA | 44 | verify (round-trip) | pqcore_mldsa44_verify | measure-pqcore | PASS | 0 | -1 | 43784 | 0 | 0 | fresh signature accepted |
| ML-DSA | 44 | verify (tampered signature) | pqcore_mldsa44_verify | measure-pqcore | PASS | 0 | -1 | 37024 | 0 | 0 | corrupt last signature byte -> OUT_OF_RANGE (-3) |
| ML-DSA | 44 | verify (tampered message) | pqcore_mldsa44_verify | measure-pqcore | PASS | 0 | -1 | 43784 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| ML-DSA | 65 | keygen | pqcore_mldsa65_keygen | measure-pqcore | PASS | 5984 | 5984 | 217256 | 0 | 0 | public+secret key pair |
| ML-DSA | 65 | sign | pqcore_mldsa65_sign | measure-pqcore | PASS | 3309 | 3309 | 200808 | 0 | 0 | signature over 32-byte message, 8-byte context |
| ML-DSA | 65 | verify (round-trip) | pqcore_mldsa65_verify | measure-pqcore | PASS | 0 | -1 | 46392 | 0 | 0 | fresh signature accepted |
| ML-DSA | 65 | verify (tampered signature) | pqcore_mldsa65_verify | measure-pqcore | PASS | 0 | -1 | 39632 | 0 | 0 | corrupt last signature byte -> OUT_OF_RANGE (-3) |
| ML-DSA | 65 | verify (tampered message) | pqcore_mldsa65_verify | measure-pqcore | PASS | 0 | -1 | 46392 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| ML-DSA | 87 | keygen | pqcore_mldsa87_keygen | measure-pqcore | PASS | 7488 | 7488 | 228040 | 0 | 0 | public+secret key pair |
| ML-DSA | 87 | sign | pqcore_mldsa87_sign | measure-pqcore | PASS | 4627 | 4627 | 206952 | 0 | 0 | signature over 32-byte message, 8-byte context |
| ML-DSA | 87 | verify (round-trip) | pqcore_mldsa87_verify | measure-pqcore | PASS | 0 | -1 | 48392 | 0 | 0 | fresh signature accepted |
| ML-DSA | 87 | verify (tampered signature) | pqcore_mldsa87_verify | measure-pqcore | PASS | 0 | -1 | 41616 | 0 | 0 | corrupt last signature byte -> OUT_OF_RANGE (-3) |
| ML-DSA | 87 | verify (tampered message) | pqcore_mldsa87_verify | measure-pqcore | PASS | 0 | -1 | 48392 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
| ML-KEM | 512 | keygen | pqcore_mlkem512_keygen | measure-pqcore | PASS | 2432 | 2432 | 31240 | 0 | 0 | encapsulation+decapsulation key pair |
| ML-KEM | 512 | encaps | pqcore_mlkem512_encaps | measure-pqcore | PASS | 800 | 800 | 13688 | 0 | 0 | ciphertext + 32-byte shared secret |
| ML-KEM | 512 | decaps (round-trip) | pqcore_mlkem512_decaps | measure-pqcore | PASS | 0 | -1 | 18248 | 0 | 0 | shared secret matches encaps |
| ML-KEM | 512 | decaps (tampered ciphertext) | pqcore_mlkem512_decaps | measure-pqcore | PASS | 0 | -1 | 18248 | 0 | 0 | implicit rejection: call OK, shared secret differs |
| ML-KEM | 768 | keygen | pqcore_mlkem768_keygen | measure-pqcore | PASS | 3584 | 3584 | 38408 | 0 | 0 | encapsulation+decapsulation key pair |
| ML-KEM | 768 | encaps | pqcore_mlkem768_encaps | measure-pqcore | PASS | 1120 | 1120 | 15992 | 0 | 0 | ciphertext + 32-byte shared secret |
| ML-KEM | 768 | decaps (round-trip) | pqcore_mlkem768_decaps | measure-pqcore | PASS | 0 | -1 | 19336 | 0 | 0 | shared secret matches encaps |
| ML-KEM | 768 | decaps (tampered ciphertext) | pqcore_mlkem768_decaps | measure-pqcore | PASS | 0 | -1 | 19336 | 0 | 0 | implicit rejection: call OK, shared secret differs |
| ML-KEM | 1024 | keygen | pqcore_mlkem1024_keygen | measure-pqcore | PASS | 4736 | 4736 | 45896 | 0 | 0 | encapsulation+decapsulation key pair |
| ML-KEM | 1024 | encaps | pqcore_mlkem1024_encaps | measure-pqcore | PASS | 1600 | 1600 | 19256 | 0 | 0 | ciphertext + 32-byte shared secret |
| ML-KEM | 1024 | decaps (round-trip) | pqcore_mlkem1024_decaps | measure-pqcore | PASS | 0 | -1 | 20584 | 0 | 0 | shared secret matches encaps |
| ML-KEM | 1024 | decaps (tampered ciphertext) | pqcore_mlkem1024_decaps | measure-pqcore | PASS | 0 | -1 | 20584 | 0 | 0 | implicit rejection: call OK, shared secret differs |
| SLH-DSA | SHA2-128f | keygen | pqcore_slhdsa128f_keygen | measure-pqcore | PASS | 96 | 96 | 73048 | 0 | 0 | public+secret key pair |
| SLH-DSA | SHA2-128f | sign | pqcore_slhdsa128f_sign | measure-pqcore | PASS | 17088 | 17088 | 124008 | 0 | 0 | signature over 32-byte message, 8-byte context |
| SLH-DSA | SHA2-128f | verify (round-trip) | pqcore_slhdsa128f_verify | measure-pqcore | PASS | 0 | -1 | 21672 | 0 | 0 | fresh signature accepted |
| SLH-DSA | SHA2-128f | verify (tampered signature) | pqcore_slhdsa128f_verify | measure-pqcore | PASS | 0 | -1 | 21672 | 0 | 0 | corrupt last signature byte -> AUTHENTICATION_FAILED (-11) |
| SLH-DSA | SHA2-128f | verify (tampered message) | pqcore_slhdsa128f_verify | measure-pqcore | PASS | 0 | -1 | 21672 | 0 | 0 | corrupt message byte -> AUTHENTICATION_FAILED (-11) |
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
- Largest host stack: ML-DSA-87 keygen 228,040 B. Largest verify: ML-DSA-87
  48,392 B. SLH-DSA sign: 124,008 B.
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

Observed UART output of the measurement image (qemu exit code 0):

```text
PQFirmware M1: RV32IMAC on qemu-system-riscv32 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
stack op SHA3-256 (64 B): 0x000005d4 bytes (depth 0x000006d4)
secure boot: SHA3-256 + LMS (RV32 stack budget)
stack op LMS verify: 0x00004398 bytes (depth 0x00004498)
secure boot: PASS (SHA3-256 + LMS)
stack op HSS verify: 0x000043d8 bytes (depth 0x000044d8)
secure boot: PASS (SHA3-256 + HSS)
stack op ML-DSA-65 verify: 0x0000b4c4 bytes (depth 0x0000b5c4)
secure boot: PASS (ML-DSA-65)
stack op ML-DSA-65 verify (tampered): 0x000017b4 bytes (depth 0x000018b4)
secure boot ML-DSA tamper check: PASS (rejected)
stack op LMS verify (tampered payload): 0x00001064 bytes (depth 0x00001164)
secure boot tamper check: PASS (rejected)
stack op LMS verify (bad signature): 0x00004a98 bytes (depth 0x00004b98)
secure boot signature check: PASS (rejected)
stack op LMS verify (null engine): 0x00000588 bytes (depth 0x00000688)
secure boot fail-closed: PASS (null engine refused)
transport: listening
transport: no external input (idle timeout)
entropy: test source OK, DRBG fail-closed: PASS
pmp: PASS (rodata RO, csp RW/NX, guard no-access)
traps: ticks=0x00000009 timer_irq=0x00000009 kicks=0x00000001 early_refused=0x00000001 expiries=0x00000001 ecall=0x00000001 faults=0x00000002
traps: PASS
boot: PASS
stack high-water: 0x0000b5c4 of 65536 bytes
```

The same values were reproduced by a second qemu run of the same ELF.

### 5.1 RV32IMAC linked operations

`Size` is the algorithm output size: signature, ciphertext/digest or n/a. Heap
is `none` for the whole image: `linker/qemu_riscv32.ld` asserts that `malloc`,
`operator new` and `operator delete` are not defined.

| Algorithm | Parameter set | Operation | Service/ABI entry | Command | Observed | Size (B) | Per-op stack high-water (B) | Heap | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SHA3-256 | - | hash (64-byte input) | `pqcore_module_sha3_256` via `pqfw_rv32_sha3_256` | run-firmware-riscv32-measure | PASS | 32 (digest) | 1,492 (0x5D4) | none | standalone hash measurement |
| ML-DSA | 65 | verify (signed image) | `pqcore_mldsa65_verify` via `pqfw_rv32_mldsa65_verify` | run-firmware-riscv32-measure | PASS | 3,309 (signature) | 46,276 (0xB4C4) | none | within the 64 KiB budget |
| ML-DSA | 65 | verify (tampered image) | `pqcore_mldsa65_verify` | run-firmware-riscv32-measure | PASS (rejected) | 3,309 | 6,068 (0x17B4) | none | rejected at the SHA3-256 payload comparison, so this row measures the hash path, not the ML-DSA math |
| LMS | h=10, embedded vector | verify (signed image) | `pqcore_lms_verify` via `pqfw_rv32_lms_verify` | run-firmware-riscv32-measure | PASS | 1,452 (signature) | 17,304 (0x4398) | none | hash-based alternative |
| HSS | 2 levels, h=5 | verify (signed image) | `pqcore_hss_verify` via `pqfw_rv32_hss_verify`; levels via `pqfw_rv32_hss_levels` | run-firmware-riscv32-measure | PASS | 2,644 (signature) | 17,368 (0x43D8) | none | levels parse is inside this row |
| LMS | h=10 | verify (tampered payload) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS (rejected) | 1,452 | 4,196 (0x1064) | none | rejected at the hash comparison |
| LMS | h=10 | verify (bad signature) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS (rejected) | 1,452 | 19,096 (0x4A98) | none | rejected by the LMS check itself |
| LMS | h=10 | verify (null engine table) | fail-closed path | run-firmware-riscv32-measure | PASS (refused) | n/a | 1,416 (0x588) | none | all-null engine table must refuse |
| - | - | whole boot (measurement image) | - | run-firmware-riscv32-measure | PASS | - | 46,532 (0xB5C4) | none | 19,004 B headroom of 65,536 |
| - | - | whole boot (normal image) | - | run-firmware-riscv32 | PASS | - | 46,516 (0xB5B4) | none | 19,020 B headroom of 65,536 |

The RV32 secure boot also links a test-only LMS signer
(`pqfw_rv32_lms_test_sign`, h=5 / LM-OTS w=8 bring-up parameter set) used by the
UART transport to sign a quote and verify it on target. It is not part of the
PQCore C ABI matrix and is not separately measured here.

### 5.2 RV32IMAC not linked

The full `pqcore-ffi` C ABI cannot be linked into this image: it depends on the
std platform and the image is `-nostdlib` (`rust/pqcore_rv32_shim/Cargo.toml`,
`src/lib.rs`). The shim depends only on `pqcore-hash`, `pqcore-lms` and
`pqcore-mldsa`, so the engine table (`bsp/qemu_riscv32/pqcore_rv32_engine.cpp`)
binds only the entries below and every other member is null.

| Algorithm | Parameter set | Operation(s) | Service/ABI entry | Observed | Exact reason |
| --- | --- | --- | --- | --- | --- |
| SHA-256 | - | hash | `pqcore_module_sha256` | not linked | the shim exports no SHA-256; `api.module_sha256` is null |
| Random bytes | - | draw | `pqcore_module_random_bytes` | not linked | the shim has no DRBG/module boundary; `api.module_random_bytes` is null (the boot prints `entropy: ... DRBG fail-closed: PASS`) |
| ML-DSA | 44 | keygen, sign, verify | `pqcore_mldsa44_*` | not linked | the shim exports ML-DSA-65 verify only; no ML-DSA-44 entry points exist |
| ML-DSA | 65 | keygen | `pqcore_mldsa65_keygen` | not linked | the shim has no keygen export |
| ML-DSA | 65 | sign | `pqcore_mldsa65_sign` | not linked | the shim has no sign export |
| ML-DSA | 87 | keygen, sign, verify | `pqcore_mldsa87_*` | not linked | no ML-DSA-87 entry points in the shim |
| ML-KEM | 512 | keygen, encaps, decaps | `pqcore_mlkem512_*` | not linked | the shim does not depend on `pqcore-mlkem` |
| ML-KEM | 768 | keygen, encaps, decaps | `pqcore_mlkem768_*` | not linked | the shim does not depend on `pqcore-mlkem` |
| ML-KEM | 1024 | keygen, encaps, decaps | `pqcore_mlkem1024_*` | not linked | the shim does not depend on `pqcore-mlkem` |
| SLH-DSA | SHA2-128f | keygen, sign, verify | `pqcore_slhdsa128f_*` | not linked | the shim does not depend on `pqcore-slhdsa` |

No linked RV32 operation exceeded the 64 KiB budget, so there is no
*over budget* row.

## 6. Platform 3 - qemu `virt`, RV64GC

Command:

```sh
make -f Makefile.pqfw run-firmware-riscv64-measure
make -f Makefile.pqfw run-firmware-riscv64
```

which expand to:

```sh
qemu-system-riscv64 -machine virt -bios none -kernel build-pqfw/rv64-measure/pqfw_firmware_rv64_measure.elf -nographic
qemu-system-riscv64 -machine virt -bios none -kernel build-pqfw/rv64/pqfw_firmware_rv64.elf -nographic
```

Observed UART output of the measurement image (qemu exit code 0):

```text
PQFirmware M1: RV64GC on qemu-system-riscv64 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
boot: PASS
stack high-water: 0x000003f0 of 65536 bytes
```

Whole boot: **1,008 B** (`0x3F0`) of 65,536. The normal image prints the same
banner and `boot: PASS` without the stack line (its output is unchanged).

| Algorithm | Parameter set | Operation(s) | Service/ABI entry | Command | Observed | Size (B) | Per-op stack high-water (B) | Heap | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ML-DSA | 44, 65, 87 | keygen, sign, verify | `pqcore_mldsa*_*` | run-firmware-riscv64-measure | not linked | n/a | not applicable | none | the RV64 image links no PQCore engine |
| ML-KEM | 512, 768, 1024 | keygen, encaps, decaps | `pqcore_mlkem*_*` | run-firmware-riscv64-measure | not linked | n/a | not applicable | none | the RV64 image links no PQCore engine |
| SLH-DSA | SHA2-128f | keygen, sign, verify | `pqcore_slhdsa128f_*` | run-firmware-riscv64-measure | not linked | n/a | not applicable | none | the RV64 image links no PQCore engine |
| SHA-256, SHA3-256 | - | hash | `pqcore_module_sha256`, `pqcore_module_sha3_256` | run-firmware-riscv64-measure | not linked | n/a | not applicable | none | the RV64 image links no PQCore engine |
| Random bytes | - | draw | `pqcore_module_random_bytes` | run-firmware-riscv64-measure | not linked | n/a | not applicable | none | the RV64 image links no PQCore engine |
| LMS, HSS | - | verify, levels | `pqcore_lms_verify`, `pqcore_hss_verify`, `pqcore_hss_public_key_levels` | run-firmware-riscv64-measure | not linked | n/a | not applicable | none | the RV64 image links no PQCore engine |
| - | - | whole boot | - | run-firmware-riscv64-measure | PASS | - | 1,008 (0x3F0) | none | 64,528 B headroom of 65,536 |

Exact reason for every not-linked row: the RV64 image's source list
(`RV64_SOURCES` in `Makefile.pqfw`) contains no PQCore engine adapter and no
shim, and no RV64 shim exists - `rust/pqcore_rv32_shim` builds for
`riscv32imac-unknown-none-elf`. `bsp/qemu_riscv64/boot.cpp` therefore runs only
the shared application session.

## 7. What is demonstrated where

| Algorithm | Parameter set | Host (full engine) | RV32IMAC (qemu) | RV64GC (qemu) |
| --- | --- | --- | --- | --- |
| ML-DSA | 44 | PASS | not linked | not linked |
| ML-DSA | 65 | PASS | verify PASS; keygen/sign not linked | not linked |
| ML-DSA | 87 | PASS | not linked | not linked |
| ML-KEM | 512 | PASS | not linked | not linked |
| ML-KEM | 768 | PASS | not linked | not linked |
| ML-KEM | 1024 | PASS | not linked | not linked |
| SLH-DSA | SHA2-128f | PASS | not linked | not linked |
| SHA-256 | - | PASS | not linked | not linked |
| SHA3-256 | - | PASS | PASS | not linked |
| Random bytes | - | PASS | not linked | not linked |
| LMS | h=10 vector | PASS | PASS | not linked |
| HSS | 2-level vector | PASS | PASS | not linked |

Counts:

- **Host**: 44 of 44 measured rows PASS; heap peak 0 on all of them.
- **RV32IMAC**: 8 measured per-op rows, all PASS (4 positive operations:
  SHA3-256, ML-DSA-65 verify, LMS verify, HSS verify; 4 negative/fail-closed:
  tampered ML-DSA image, tampered LMS payload, bad LMS signature, null
  engine), plus whole boot PASS. 0 operations over budget.
- **RV64GC**: 0 PQCore operations linked; whole boot PASS at 1,008 B.

### 7.1 What would be needed to bring each host-only operation to bare metal

Two things are always required: a **link export** (the operation must exist as
a no_std shim export and be bound in the engine table) and **stack headroom**
(an RV32 measurement proving the operation fits the 64 KiB budget). The host
figures below are x86-64 indications only - they are not RV32 numbers and do
not prove anything about RV32; the ML-DSA-65 case shows how close they can be
(host verify 46,392 B vs RV32 verify 46,276 B) and how far (host keygen
217,256 B).

| Algorithm | Host-only operations today | Needed link export | Stack headroom consideration |
| --- | --- | --- | --- |
| SHA-256 | hash | shim export of SHA-256 from `pqcore-hash` + engine table entry | host 888 B; small, but still needs an RV32 measurement |
| Random bytes | draw | a DRBG/module boundary in the shim (`module_create`/`instantiate_drbg`/`random_bytes`) plus an entropy source | host 1,960 B; the RV32 image deliberately fails closed today |
| ML-DSA | 44: keygen/sign/verify; 65: keygen/sign; 87: keygen/sign/verify | shim exports for each parameter set and operation + engine table entries | host keygen 205,192-228,040 B and sign 195,752-206,952 B are far above 64 KiB; verify 43,784-48,392 B is plausible. Keygen/sign would likely need a PQCore stack reduction before they can fit, like the verify path got (116,484 -> 46,228 B on RV32) |
| ML-KEM | 512/768/1024: keygen/encaps/decaps | shim must depend on `pqcore-mlkem`, export all nine operations, + engine table entries (+ entropy for keygen) | host keygen 31,240-45,896 B, encaps 13,688-19,256 B, decaps 18,248-20,584 B are all under 64 KiB on host - plausible, but unproven on RV32 |
| SLH-DSA | SHA2-128f: keygen/sign/verify | shim must depend on `pqcore-slhdsa`, export the three operations, + engine table entries | host keygen 73,048 B and sign 124,008 B exceed 64 KiB already on host; verify 21,672 B is plausible. Keygen/sign would need reduction or offload |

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
  `AUTHENTICATION_FAILED`.
- **Largest measured stacks**: host ML-DSA-87 keygen 228,040 B; RV32 ML-DSA-65
  verify 46,276 B per-op with whole boot at 46,532 B of 65,536 B.
- **Repeatability**: host output identical across two runs of the same binary;
  RV32 per-op values identical across two qemu runs of the same ELF.

## 9. Regression gates kept green

| Command | Observed |
| --- | --- |
| `make -f Makefile.pqfw test` | `pqfw layered host tests: 4638 checks, 0 failures` / `RESULT: PASS` |
| `make -f Makefile.pqfw test-sanitize` | `pqfw layered host tests: 4638 checks, 0 failures` / `RESULT: PASS` (ASan + UBSan) |
| `make -f Makefile.pqfw run-firmware-riscv32` | PASS, qemu exit 0, `stack high-water: 0x0000b5b4 of 65536 bytes` |
| `make -f Makefile.pqfw run-firmware-riscv64` | PASS, qemu exit 0 |
| `make -f Makefile.pqfw measure-pqcore` | PASS, 44/44 rows |
| `make -f Makefile.pqfw run-firmware-riscv32-measure` | PASS, qemu exit 0 |
| `make -f Makefile.pqfw run-firmware-riscv64-measure` | PASS, qemu exit 0, 1,008 B whole boot |

The normal images' UART output is unchanged by the measurement
instrumentation; the measurement images are separate builds
(`-DPQFW_STACK_MEASURE`).
