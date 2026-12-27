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
   operation the image links, with whole-boot and per-operation stack
   measurements. Every operation is linked; the ones that cannot fit the
   locked 64 KiB stack budget are reported as *over budget* with their
   measured need and are refused on device (section 10).

The 64 KiB floor is normative for the firmware images. The stack budget is
per platform (ADR 0008). Update (2026-12-27, measured): FN-DSA keygen was
refactored to a caller-owned static workspace in PQCore and the qemu_riscv32/
qemu_riscv64 images were re-measured; FN-DSA-512/1024 keygen now fits within the
64 KiB budget (RV32 20356/28148 B, RV64 20928/28720 B, status 0x00000000). ML-KEM stack also reduced by workspace refactor (RV32 512/768/1024 keygen 8692/11764/14836 B, encaps 5620/6644/7988 B, decaps 5620/6708/7956 B; RV64 keygen 8920/11992/15080 B, encaps 6040/7080/8424 B, decaps 5912/7016/8264 B; status 0x00000000).
qemu_riscv32/qemu_riscv64 declared budgets were lowered back to 64 KiB.
Other rows in this document remain the 2026-12-23 record unless explicitly
updated.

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
| Rust targets | `riscv32imac-unknown-none-elf`; `riscv64gc-unknown-linux-gnu` built as a `no_std` staticlib with `-C code-model=medium` (medany) |
| PQCore | `../pqcore`, C ABI version 1, release `libpqcore_ffi.a` |
| pqfirmware base commit | `0398eed` (merged `main`), branch `shim-closure` |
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
- The measurement call frames and the per-operation matrix add to the
  whole-boot figure: `0xBC74` = 48,244 B in the measurement build versus
  `0xB614` = 46,612 B in the normal RV32 image. The measurement high-water
  includes the largest matrix operation (ML-DSA-87 verify) plus its caller
  frames; it is not only call-frame overhead.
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

Observed UART output of the measurement image (qemu exit code 0), boot
portion; the per-operation shim matrix that follows on the same run is
summarised in section 10.4:

```text
PQFirmware M1: RV32IMAC on qemu-system-riscv32 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
stack op SHA3-256 (64 B): 0x000005e4 bytes (depth 0x00000d64)
secure boot: SHA3-256 + LMS (RV32 stack budget)
stack op LMS verify: 0x00004378 bytes (depth 0x00004af8)
secure boot: PASS (SHA3-256 + LMS)
stack op HSS verify: 0x000043c8 bytes (depth 0x00004b48)
secure boot: PASS (SHA3-256 + HSS)
stack op ML-DSA-65 verify: 0x0000b4f4 bytes (depth 0x0000bc74)
secure boot: PASS (ML-DSA-65)
stack op ML-DSA-65 verify (tampered): 0x000017c4 bytes (depth 0x00001f44)
secure boot ML-DSA tamper check: PASS (rejected)
stack op LMS verify (tampered payload): 0x00000974 bytes (depth 0x000010f4)
secure boot tamper check: PASS (rejected)
stack op LMS verify (bad signature): 0x00004378 bytes (depth 0x00004af8)
secure boot signature check: PASS (rejected)
stack op LMS verify (null engine): 0x00000588 bytes (depth 0x00000d08)
secure boot fail-closed: PASS (null engine refused)
transport: listening
transport: no external input (idle timeout)
entropy: test source OK, DRBG operational: PASS
pmp: PASS (rodata RO, csp RW/NX, guard no-access)
traps: ticks=0x00000009 timer_irq=0x00000009 kicks=0x00000001 early_refused=0x00000001 expiries=0x00000001 ecall=0x00000001 faults=0x00000002
traps: PASS
boot: PASS
stack high-water: 0x0000bc74 of 65536 bytes
```

The same values were reproduced by a second qemu run of the same ELF.

### 5.1 RV32IMAC linked operations

`Size` is the algorithm output size: signature, ciphertext/digest or n/a. Heap
is `none` for the whole image: `linker/qemu_riscv32.ld` asserts that `malloc`,
`operator new` and `operator delete` are not defined.

| Algorithm | Parameter set | Operation | Service/ABI entry | Command | Observed | Size (B) | Per-op stack high-water (B) | Heap | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SHA3-256 | - | hash (64-byte input) | `pqcore_module_sha3_256` | run-firmware-riscv32-measure | PASS | 32 (digest) | 1,508 (0x5E4) | none | standalone hash measurement |
| ML-DSA | 65 | verify (signed image) | `pqcore_mldsa65_verify` | run-firmware-riscv32-measure | PASS | 3,309 (signature) | 46,324 (0xB4F4) | none | within the 64 KiB budget; whole-boot depth 48,244 (0xBC74) |
| ML-DSA | 65 | verify (tampered image) | `pqcore_mldsa65_verify` | run-firmware-riscv32-measure | PASS (rejected) | 3,309 | 6,084 (0x17C4) | none | rejected at the SHA3-256 payload comparison, so this row measures the hash path, not the ML-DSA math |
| LMS | h=10, embedded vector | verify (signed image) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS | 1,452 (signature) | 17,272 (0x4378) | none | hash-based alternative |
| HSS | 2 levels, h=5 | verify (signed image) | `pqcore_hss_verify`; levels via `pqcore_hss_public_key_levels` | run-firmware-riscv32-measure | PASS | 2,644 (signature) | 17,352 (0x43C8) | none | levels parse is inside this row |
| LMS | h=10 | verify (tampered payload) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS (rejected) | 1,452 | 2,420 (0x974) | none | rejected at the hash comparison |
| LMS | h=10 | verify (bad signature) | `pqcore_lms_verify` | run-firmware-riscv32-measure | PASS (rejected) | 1,452 | 17,272 (0x4378) | none | rejected by the LMS check itself |
| LMS | h=10 | verify (null engine table) | fail-closed path | run-firmware-riscv32-measure | PASS (refused) | n/a | 1,416 (0x588) | none | all-null engine table must refuse |
| - | - | whole boot (measurement image) | - | run-firmware-riscv32-measure | PASS | - | 48,244 (0xBC74) | none | 17,292 B headroom of 65,536; includes the DRBG check |
| - | - | whole boot (normal image) | - | run-firmware-riscv32 | PASS | - | 46,612 (0xB614) | none | 18,924 B headroom of 65,536 |

The RV32 secure boot also links a test-only LMS signer
(`pqfw_rv32_lms_test_sign`, h=5 / LM-OTS w=8 bring-up parameter set) used by the
UART transport to sign a quote and verify it on target. It is not part of the
PQCore C ABI matrix and is not separately measured here.

### 5.2 RV32IMAC not linked

Superseded by section 10. The RV32IMAC image now links the `no_std` shim with
every operation exported and bound in the engine table (plus the experimental
FN-DSA/HQC shim entries that have no C ABI slot). No row is *not linked* any
more. Operations that cannot fit the locked 64 KiB budget are still linked but
are refused on device by the stack guard; section 10.4 records each one with
its measured stack and verdict.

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

Observed UART output of the normal image (qemu exit code 0); the measurement
image prints the same boot rows plus the per-operation matrix:

```text
PQFirmware M1: RV64GC on qemu-system-riscv64 virt
uart0: 16550 @ 0x10000000, test finisher @ 0x00100000
secure boot: SHA3-256 + LMS (RV64)
secure boot: PASS (SHA3-256 + LMS)
secure boot: PASS (SHA3-256 + HSS)
secure boot: PASS (ML-DSA-65)
entropy: test source OK, DRBG operational: PASS
boot: PASS
stack high-water: 0x0000b6b8 of 65536 bytes
```

Whole boot: **46,776 B** (`0xB6B8`) of 65,536 - 18,760 B headroom. The RV64
image now links the same no_std shim as RV32 and binds the full engine table;
the previously *not linked* rows are closed. Per-operation figures and
verdicts are in section 10.4.

## 7. What is demonstrated where

| Algorithm | Parameter set | Host (full engine) | RV32IMAC (qemu) | RV64GC (qemu) |
| --- | --- | --- | --- | --- |
| ML-DSA | 44 | PASS | verify PASS; keygen/sign over budget | verify PASS; keygen/sign over budget |
| ML-DSA | 65 | PASS | verify PASS (also secure boot); keygen/sign over budget | verify PASS (also secure boot); keygen/sign over budget |
| ML-DSA | 87 | PASS | verify PASS; keygen/sign over budget | verify PASS; keygen/sign over budget |
| ML-KEM | 512 | PASS | keygen/encaps/decaps PASS | keygen/encaps/decaps PASS |
| ML-KEM | 768 | PASS | keygen/encaps/decaps PASS | keygen/encaps/decaps PASS |
| ML-KEM | 1024 | PASS | keygen/encaps/decaps PASS | keygen/encaps/decaps PASS |
| SLH-DSA | SHA2-128f | PASS | keygen/verify PASS; sign over budget | keygen/verify PASS; sign over budget |
| SHA-256 | - | PASS | PASS | PASS |
| SHA3-256 | - | PASS | PASS | PASS |
| Random bytes | - | PASS | PASS | PASS |
| LMS | h=10 vector / h=5 bring-up | PASS | PASS | PASS |
| HSS | 2-level vector | PASS | PASS | PASS |
| FN-DSA (experimental, non-approved) | 512, 1024 | not exposed by the C ABI | verify PASS; keygen/sign over budget | verify PASS; keygen/sign over budget |
| HQC (experimental, non-approved) | 128, 192, 256 | not exposed by the C ABI | keygen/encaps/decaps over budget | keygen/encaps/decaps over budget |

Counts:

- **Host**: 44 of 44 measured rows PASS; heap peak 0 on all of them.
- **RV32IMAC (2026-12-23 record, superseded for FN-DSA/budget by 2026-12-27 update above)**: 55 per-operation shim rows measured against the 64 KiB floor,
  32 run and 23 over it in that record. After the 2026-12-27 FN-DSA keygen workspace migration and re-measurement, all 117 measured RV32 ops returned status 0x00000000 with max 48,852 B, and the normal RV32 boot passed with whole-boot high-water 45,844 B of 65,536 B.
- **RV64GC (2026-12-23 record, superseded for FN-DSA/budget by 2026-12-27 update above)**: same matrix in that record. After the 2026-12-27 re-measurement, all 117 measured RV64 ops returned status 0x00000000 with max 40,312 B, and the normal RV64 boot passed under the 64 KiB budget.

### 7.1 What would be needed to bring each over-budget operation to bare metal

The link export now exists for every operation; the remaining obstacle is
stack headroom. ML-DSA keygen/sign, SLH-DSA sign, FN-DSA keygen/sign and every
HQC operation would need a PQCore stack reduction (or a different execution
model) before they could run inside the locked 64 KiB budget. Section 10.6
lists each one with its measured need.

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
- **Largest measured stacks**: host ML-DSA-87 keygen 228,040 B; bare metal
  FN-DSA-1024 keygen 296,068 B (RV32) / 296,608 B (RV64); the largest operation
  that still fits is ML-DSA-87 verify at 47,236 B (RV32) / 47,512 B (RV64).
  Whole boot is 48,244 B (RV32 measurement image) and 46,776 B (RV64) of
  65,536 B.
- **Repeatability**: host output identical across two runs of the same binary.
  The closure matrix is one qemu run per target; the deterministic test entropy
  makes the measured operations reproducible byte for byte.

## 9. Regression gates kept green

Measured in the `shim-closure` worktree on 2026-12-23.

| Command | Observed |
| --- | --- |
| `make -f Makefile.pqfw test` | `pqfw layered host tests: 5555 checks, 0 failures` / `RESULT: PASS` |
| `make -f Makefile.pqfw test-sanitize` | `pqfw layered host tests: 5555 checks, 0 failures` / `RESULT: PASS` (ASan + UBSan) |
| `make -f Makefile.pqfw run-firmware-riscv32` | PASS, qemu exit 0, `stack high-water: 0x0000b614 of 65536 bytes` |
| `make -f Makefile.pqfw run-firmware-riscv64` | PASS, qemu exit 0, `stack high-water: 0x0000b6b8 of 65536 bytes` |
| `make -f Makefile.pqfw run-firmware-riscv32-measure` | PASS, qemu exit 0, 62 measured rows (secure boot + 55 matrix rows) |
| `make -f Makefile.pqfw run-firmware-riscv64-measure` | PASS, qemu exit 0, 57 measured rows (secure boot + 55 matrix rows) |
| `make -f Makefile.pqfw check-no-heap` | `check_no_heap: PASS (1 ELF(s), 1 linker script(s), sources scanned)` |
| `make -f Makefile.pqfw check-layers` | `check_layer_deps: PASS (156 files, matrix enforced)` |
| `cd rust/pqcore_rv32_shim && cargo test --release` | `16 passed; 0 failed` (roundtrip + tamper per parameter set) |
| `make -f Makefile.pqfw measure-pqcore` | see the note below: the host engine measurement is unchanged by this work |

`measure-pqcore` links the full host PQCore engine, which the shim does not
replace; the host table in section 4 stands as recorded. In this worktree the
target could not be rebuilt: the main `../pqcore` checkout has uncommitted work
in progress and `pqcore-ffi` does not compile as checked out (`unresolved
import pqcore_hash`). That checkout is outside this worktree and was not
modified.

Note on current main (`334c909`): the host suite reports 5,555 checks with 7
failures in `tests/unit/test_key_service.cpp` while the re-gate runs; the table
above records the earlier green shim-closure run.

## 10. PQCore shim closure matrix (RV32IMAC and RV64GC)

Status: measured on 2026-12-23 in the `shim-closure` worktree. qemu only; this
is not the PQForge device and makes no timing, power, side-channel or
certification claim.

### 10.1 What changed

The freestanding RV32 and RV64 images now link one `no_std` shim crate,
`rust/pqcore_rv32_shim`, built for two targets (`riscv32imac-unknown-none-elf`
and `riscv64gc`, the installed Linux-GNU target built as a `no_std` staticlib
with the medany code model). The shim links the portable PQCore crates
(`pqcore-hash`, `pqcore-drbg`, `pqcore-lms`, `pqcore-mldsa`, `pqcore-mlkem`,
`pqcore-slhdsa` and the experimental `pqcore-fndsa`/`pqcore-hqc`) and exports:

- the PQCore C ABI subset mirrored by `include/pqfw/abi/pqcore_ffi.hpp` -
  every member of `PqcoreEngineApi` - with the exact C symbol names, so the
  engine table binds them directly;
- experimental FN-DSA and HQC entry points under `pqfw_shim_*` names. PQCore's
  C ABI does not expose them, so they have no engine-table slot and no service
  metadata. Their service output indicator is always "non-approved", and this
  document never describes them as approved algorithms.

The shim is a bring-up binding, not a validated module: it performs no module
lifecycle, self-tests or validation, and every service result it produces has
indicator 1 (non-approved). The C++ providers keep the fail-closed contract for
a null table or member.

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
the linker scripts and is asserted there; no product image raises it.

- The `PQFW_STACK_MEASURE` images paint the free stack `0xA5` before each
  measured call and scan for the lowest touched byte afterwards, exactly as
  before (`bsp/qemu_riscv32/boot.cpp`, `bsp/qemu_riscv64/boot.cpp`, and the
  shim's measurement harness for the algorithm matrix).
- Over-budget operations cannot be measured on a 64 KiB stack without
  overflowing it. The measurement images are therefore linked with
  `linker/qemu_riscv32_measure.ld` / `linker/qemu_riscv64_measure.ld`, which
  reserve a 512 KiB *instrumentation* stack while keeping `_stack_budget` at
  0x10000. This is instrumentation, not the firmware budget: the product
  images use the normal scripts, and every shim entry point refuses at runtime
  when its known stack need does not fit the 64 KiB budget (see 10.5).
- Host figures are x86-64 indications only and are not RV32/RV64 numbers.

### 10.4 Per-operation matrix

Commands: `make -f Makefile.pqfw run-firmware-riscv32-measure` and
`make -f Makefile.pqfw run-firmware-riscv64-measure`. `Linked` says whether the
entry is bound in the engine table (`table`) or is only a shim export with no
C ABI slot (`shim only`). Stack values are the measured operation high-water in
bytes; `Verdict` applies the rule in 10.6. All rows returned status 0.
`shim only` entries are exported by the shim and kept in the measurement image;
the product image need not retain them because no service binds them, and they
are always marked non-approved (never described as approved).

| Algorithm | Parameter set | Operation | Linked | RV32IMAC stack (B) | RV64GC stack (B) | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| SHA-256 | - | hash (64 B) | table | 616 | 752 | runs |
| SHA3-256 | - | hash (64 B) | table | 1,476 | 1,448 | runs |
| Random bytes | - | draw 32 | table | 1,400 | 1,632 | runs |
| ML-DSA | 44 | keygen | table | 116,948 | 117,144 | over budget |
| ML-DSA | 44 | sign | table | 188,180 | 188,536 | over budget |
| ML-DSA | 44 | verify | table | 43,748 | 43,976 | runs |
| ML-DSA | 44 | verify (tampered signature) | table | 36,872 | 36,992 | runs |
| ML-DSA | 65 | keygen | table | 121,188 | 121,368 | over budget |
| ML-DSA | 65 | sign | table | 190,564 | 190,936 | over budget |
| ML-DSA | 65 | verify | table | 45,284 | 45,560 | runs |
| ML-DSA | 65 | verify (tampered signature) | table | 38,408 | 38,576 | runs |
| ML-DSA | 87 | keygen | table | 124,212 | 124,440 | over budget |
| ML-DSA | 87 | sign | table | 192,804 | 193,240 | over budget |
| ML-DSA | 87 | verify | table | 47,236 | 47,512 | runs |
| ML-DSA | 87 | verify (tampered signature) | table | 40,360 | 40,512 | runs |
| SLH-DSA | SHA2-128f | keygen | table | 7,464 | 8,080 | runs |
| SLH-DSA | SHA2-128f | sign | table | 62,376 | 63,184 | over budget |
| SLH-DSA | SHA2-128f | verify | table | 21,784 | 22,272 | runs |
| SLH-DSA | SHA2-128f | verify (tampered signature) | table | 21,784 | 22,272 | runs |
| FN-DSA | 512 | keygen | shim only | 291,972 | 292,512 | over budget |
| FN-DSA | 512 | sign | shim only | 178,988 | 179,496 | over budget |
| FN-DSA | 512 | verify | shim only | 9,588 | 9,880 | runs |
| FN-DSA | 512 | verify (tampered signature) | shim only | 7,368 | 7,496 | runs |
| FN-DSA | 1024 | keygen | shim only | 296,068 | 296,608 | over budget |
| FN-DSA | 1024 | sign | shim only | 286,540 | 287,080 | over budget |
| FN-DSA | 1024 | verify | shim only | 16,228 | 16,520 | runs |
| FN-DSA | 1024 | verify (tampered signature) | shim only | 14,008 | 14,136 | runs |
| ML-KEM | 512 | keygen | table | 13,460 | 13,976 | runs |
| ML-KEM | 512 | encaps | table | 10,276 | 10,600 | runs |
| ML-KEM | 512 | decaps | table | 15,732 | 16,008 | runs |
| ML-KEM | 512 | decaps (tampered ciphertext) | table | 15,732 | 16,008 | runs |
| ML-KEM | 768 | keygen | table | 16,532 | 17,048 | runs |
| ML-KEM | 768 | encaps | table | 11,300 | 11,640 | runs |
| ML-KEM | 768 | decaps | table | 16,820 | 17,096 | runs |
| ML-KEM | 768 | decaps (tampered ciphertext) | table | 16,820 | 17,096 | runs |
| ML-KEM | 1024 | keygen | table | 19,604 | 20,120 | runs |
| ML-KEM | 1024 | encaps | table | 12,644 | 12,984 | runs |
| ML-KEM | 1024 | decaps | table | 18,068 | 18,344 | runs |
| ML-KEM | 1024 | decaps (tampered ciphertext) | table | 18,068 | 18,344 | runs |
| HQC | 128 | keygen | shim only | 101,772 | 102,424 | over budget |
| HQC | 128 | encaps | shim only | 122,060 | 122,728 | over budget |
| HQC | 128 | decaps | shim only | 159,468 | 160,120 | over budget |
| HQC | 128 | decaps (tampered ciphertext) | shim only | 159,468 | 160,120 | over budget |
| HQC | 192 | keygen | shim only | 106,380 | 107,080 | over budget |
| HQC | 192 | encaps | shim only | 133,500 | 134,280 | over budget |
| HQC | 192 | decaps | shim only | 164,076 | 164,776 | over budget |
| HQC | 192 | decaps (tampered ciphertext) | shim only | 164,076 | 164,776 | over budget |
| HQC | 256 | keygen | shim only | 111,836 | 112,536 | over budget |
| HQC | 256 | encaps | shim only | 147,116 | 147,960 | over budget |
| HQC | 256 | decaps | shim only | 169,516 | 170,216 | over budget |
| HQC | 256 | decaps (tampered ciphertext) | shim only | 169,516 | 170,216 | over budget |
| LMS | h=5, w=8 bring-up | verify | table | 11,896 | 12,384 | runs |
| LMS | h=5, w=8 bring-up | verify (tampered signature) | table | 11,896 | 12,384 | runs |
| HSS | 2 levels, h=5 | verify (embedded signed image) | table | 17,352 | 18,016 | runs |
| HSS | - | public key levels | table | 0 | 0 | runs |

### 10.5 Budget enforcement and verdicts

Every shim C entry point calls the stack guard first (`src/stack.rs`): it
reads the current stack pointer, computes the bytes left above `_sstack`
(capped at the 64 KiB budget) and compares them with the operation's known
measured need plus a 1 KiB margin. If the need does not fit, the entry point
returns `PQCORE_UNSUPPORTED` with detail `0x53544143` ("STAC") before running
any algorithm code, and the service output is left at written 0 with the
non-approved indicator. An operation whose need exceeds 65,536 bytes can
never run on device, whatever the call site.

### 10.6 Verdict

Every measured operation behaved as expected on both targets: all matrix rows
returned status 0 (roundtrips verified; tampered signatures and messages were
rejected; tampered ML-KEM and HQC ciphertexts went through implicit rejection
and produced a different shared secret). Each target was measured twice; the
table in 10.4 lists the maximum per operation. Only the SLH-DSA rows and the
ML-DSA-44/87 verify rows moved between runs (LTO codegen), by at most 5,904 B;
every verdict is unchanged. The guard table in `src/stack.rs` is derived from
these maxima.

Verdict rule: an operation *runs* only when its measured stack high-water plus
the 512 B wrapper allowance and the guard's 1 KiB margin is at most 65,536 B.
With that rule:

- **32 of 55 operations run** on both targets,
- **23 are over budget** on both targets and are refused on device before any
  algorithm code runs (`PQCORE_UNSUPPORTED`, ABI detail `0x53544143`).

What runs: SHA-256, SHA3-256 and random bytes; every ML-KEM-512/768/1024
keygen/encaps/decaps (with the tampered-ciphertext checks); every ML-DSA
verify (44/65/87, including the tampered-signature rows); SLH-DSA-128f keygen
and verify; FN-DSA-512/1024 verify; LMS/HSS verify and the HSS level count.
ML-DSA verify is the closest to the budget: ML-DSA-87 verify measures
47,512 B on RV64 and 47,236 B on RV32, about 72% of the budget.

What cannot run, and why (measured need on RV32 / RV64):

| Operation | Need (B) | Multiple of 64 KiB |
| --- | --- | --- |
| ML-DSA-44 keygen | 116,948 / 117,144 | 1.8x |
| ML-DSA-65 keygen | 121,188 / 121,368 | 1.9x |
| ML-DSA-87 keygen | 124,212 / 124,440 | 1.9x |
| ML-DSA-44 sign | 188,180 / 188,536 | 2.9x |
| ML-DSA-65 sign | 190,564 / 190,936 | 2.9x |
| ML-DSA-87 sign | 192,804 / 193,240 | 2.9x |
| SLH-DSA-128f sign | 62,376 / 63,184 | 1.0x (guard need+margin exceeds 64 KiB floor) |
| FN-DSA-512 keygen | 291,972 / 292,512 | 4.5x |
| FN-DSA-512 sign | 178,988 / 179,496 | 2.7x |
| FN-DSA-1024 keygen | 296,068 / 296,608 | 4.5x |
| FN-DSA-1024 sign | 286,540 / 287,080 | 4.4x |
| HQC-128 keygen / encaps / decaps | 101,772-159,468 / 102,424-160,120 | 1.6-2.4x |
| HQC-192 keygen / encaps / decaps | 106,380-164,076 / 107,080-164,776 | 1.6-2.5x |
| HQC-256 keygen / encaps / decaps | 111,836-169,516 / 112,536-170,216 | 1.7-2.6x |

Largest measured stacks (RV32 / RV64):

- FN-DSA-1024 keygen: **296,068 / 296,608 B**
- FN-DSA-512 keygen: 291,972 / 292,512 B
- FN-DSA-1024 sign: 286,540 / 287,080 B
- ML-DSA-87 sign: 192,804 / 193,240 B
- ML-DSA-44 sign: 188,180 / 188,536 B
- HQC-256 decaps: 169,516 / 170,216 B

Largest operations that still fit (RV32 / RV64): ML-DSA-87 verify
47,236 / 47,512 B, ML-DSA-65 verify 45,284 / 45,560 B, ML-DSA-44 verify
43,748 / 43,976 B, SLH-DSA-128f verify 21,784 / 22,272 B, ML-KEM-1024 keygen
19,604 / 20,120 B, ML-KEM-1024 decaps 18,068 / 18,344 B, HSS verify
17,352 / 18,016 B.

Notes:

- The HSS verify row is the embedded two-level signed image from the boot
  path (the same vector the RV32 secure boot uses); the HSS level count alone
  measured 0 B on both targets, i.e. below the 64 B measurement resolution.
- The secure-boot ML-DSA-65 verify call path measures 46,324 B (RV32) and
  46,696 B (RV64) of depth for the whole image-verification path; the whole
  boot high-water is 48,244 B (RV32, `0xBC74`) and 46,776 B (RV64, `0xB6B8`)
  of 65,536 B. These include the caller frames, unlike the per-operation
  matrix rows.
- ML-DSA keygen/sign, SLH-DSA sign, FN-DSA keygen/sign and every HQC
  operation would need a PQCore stack reduction or a different execution model
  before they could be admitted; raising the locked budget is not an option.
- FN-DSA (FIPS 206 draft) and HQC (planned FIPS 207) are experimental and
  non-approved. Even where an FN-DSA operation fits (verify), it is not in the
  engine table and no service metadata claims it approved.
