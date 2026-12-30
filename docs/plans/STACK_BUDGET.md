# Stack budget plan (per-platform budgets, reduction options, decision matrix)

- Status: superseded analysis with current 2026-12-27/30 status recorded here.
  Measurements are qemu/host only; no silicon, no selected MCU part, no
  datasheet numbers. Nothing here is a certification, timing or side-channel
  claim.
- Current status (2026-12-30): **all measured operations fit the 64 KiB floor
  on qemu RV32/RV64, ARM MPS2 and AArch64 virt**. The 2026-12-23 320 KiB plan
  and its breakdown tables in sections 2-8.2 are retained below only as
  clearly labelled historical analysis; they are superseded by the 2026-12-27
  PQCore workspace/stack reductions and the 2026-12-30 re-verification.
  - `qemu_riscv32`: 123 measured operations, all status 0, max 39,844 B
    (HQC-256 encaps); normal whole boot 45,844 B (`0xB314`) of 65,536 B.
  - `qemu_riscv64`: 119 measured operations, all status 0, max 40,312 B
    (HQC-256 encaps); normal whole boot 43,160 B (`0xA898`) of 65,536 B.
  - FN-DSA keygen is now 20,356/28,148 B (RV32 FN-DSA-512/1024) and
    20,928/28,720 B (RV64), after moving the NTRU solver scratch to the
    caller-owned `KeygenWorkspace` leased from static BSS. FN-DSA-1024 sign is
    29,180 B (RV32) / 26,168 B (RV64).
  - ML-KEM uses caller-owned `MlKemKeygenWorkspace`, `MlKemEncapsWorkspace`
    and `MlKemDecapsWorkspace` leased from static BSS; max keygen is
    14,836/15,080 B, encaps 7,988/8,424 B, decaps 7,956/8,264 B.
  - ML-DSA max keygen/sign/verify is 16,772/15,876/16,276 B (RV32) and
    17,192/16,312/16,520 B (RV64); SLH-DSA-SHAKE max sign is 13,156/13,864 B;
    LMS/HSS verify is 17,272/17,352 B (RV32) and 17,872/18,016 B (RV64).
  - `qemu_arm_mps2` and `qemu_aarch64_virt` each record 117 operations, max
    39,892/40,344 B (HQC-256 encaps), `expected_over_budget: []`.
  - `host_sim` records 44 operations, max ML-DSA-87 keygen 291,304 B
    (x86-64 indicator only; `enforce_budget: false`).
  - `config/stack_budgets.txt` keeps `qemu_riscv32`/`qemu_riscv64` at 65,536 B;
    the temporary 320 KiB qemu bring-up budgets were removed. The authoritative
    measured baselines are `scripts/ci/stack_budget.json`; the measured matrix
    is `docs/ALGORITHM_DEMONSTRATION.md` §10.4.
- Historical date of the analysis below: 2026-12-23. Earlier worktree notes
  mentioning a shadow header `/tmp/opencode/fixed-include` applied only to an
  old checkout that did not compile; the current tree builds directly without
  any shadow header.
- Related: [ADR 0002](../adr/0002-64kib-stack-budget.md) (64 KiB floor),
  [ADR 0008](../adr/0008-per-platform-stack-budget.md) (per-platform budget),
  [ALGORITHM_DEMONSTRATION.md](../ALGORITHM_DEMONSTRATION.md) (measured matrix),
  [MEMORY_MAP.md](../MEMORY_MAP.md), [FAULT_MODEL.md](../FAULT_MODEL.md),
  [RTL_COSIM_AND_ACCELERATION.md](../RTL_COSIM_AND_ACCELERATION.md)

## 1. Summary

The 64 KiB floor stays normative for every platform. At the 2026-12-23
snapshot, operations fell into three populations: those already inside the
floor; those over the floor due to fixed maxima larger than the parameter set
needs (SLH-DSA sign, ML-DSA keygen/sign); and those over the floor because of
large algorithm working sets (FN-DSA keygen/sign, HQC). That analysis led to
the workspace/stack refactor completed on 2026-12-27:

1. **Already inside the floor at that time** - ML-KEM, ML-DSA verify, SLH-DSA
   keygen/verify, FN-DSA verify, LMS/HSS. The whole secure boot was over 48,000
   B in the measurement image; it is now 45,844 B (RV32) / 43,160 B (RV64).
2. **Fixed by parameter/max-buffer reductions** - SLH-DSA sign and ML-DSA
   keygen/sign/verify were reduced so their current maxima are 13,156 B (SLH
   sign RV32), 16,772 B (ML-DSA keygen RV32) and 16,276 B (ML-DSA verify RV32).
3. **Fixed by caller-owned static-BSS workspaces** - FN-DSA keygen
   (`KeygenWorkspace`) and ML-KEM keygen/encaps/decaps
   (`MlKemKeygenWorkspace`, `MlKemEncapsWorkspace`,
   `MlKemDecapsWorkspace`) no longer hold their large working sets on the
   stack. HQC reductions bring its worst operation (HQC-256 encaps) to
   39,844 B (RV32) / 40,312 B (RV64), the largest measured qemu operation.

The current declared budgets are the rows of `config/stack_budgets.txt`:
65,536 B for `qemu_riscv32`, `qemu_riscv64`, `qemu_arm_mps2`,
`qemu_aarch64_virt` and the product default; 131,072 B for `host_sim` (a
measurement harness platform, `enforce_budget: false`). No platform needs a
budget above 64 KiB for any measured shim operation. The historical 2026-12-23
recommendations (320 KiB qemu budgets, 128 KiB host, conditional product raises)
are retained in section 8.3 as superseded history only.

## 2. Method and evidence chain

> **Historical 2026-12-23 analysis (superseded).** Sections 2 through 8.2
> describe the pre-reduction measurements, reconstruction method, breakdowns
> and candidate budgets from the 2026-12-23 `budget-impl` snapshot. They are
> kept for audit history only and do not describe the current tree.


### 2.1 What was rebuilt

The RV32 measurement image was rebuilt in this worktree
(`stack-budget-plan`) with `-fstack-usage`:

```sh
make -f Makefile.pqfw firmware-riscv32-measure \
  CPPFLAGS="-I/tmp/opencode/fixed-include -Iinclude" \
  CXXFLAGS="-O2 -g -fstack-usage"
```

`/tmp/opencode/fixed-include` is a shadow copy of
`include/pqfw/crypto/pqcore_key_service.hpp` with the duplicated `case`
labels at lines 108-111 removed (identical semantics - all three cases
returned 0). The branch as checked out does not compile, and this plan is not
allowed to change code; no file in the worktree was modified. The RV64
measurement image and the RV32/RV64/host product images were built the same
way (the ARM image needs no shadow header - it links no key service).

### 2.2 How the call graph was reconstructed

`scripts/check_stack_budget.py` combines GCC `.su` records with a call graph
from `objdump`. That is not enough here: the Rust shim has no `.su` records at
all, and RISC-V calls are `auipc ra; jalr` pairs that `objdump` does not
resolve to symbols. The reconstruction used for this plan
(`/tmp/opencode/stack_analysis.py`, analysis tool, not committed) does:

- **frames** by abstract interpretation of each function's prologue:
  `addi sp, sp, -N` and `lui r, hi; addi r, r, lo; sub sp, sp, r` (the Rust
  code allocates most of its frame with the second pattern), tracking the
  running `sp` offset so scoped allocations and epilogues are handled;
- **edges** from `jal`/`j`/`tail` absolute targets and `auipc`+`jalr` pairs,
  resolving addresses to the enclosing symbol, with tail calls modelled as
  frame replacement, and unresolved `jalr` counted (never guessed) as
  indirect call sites;
- **worst path** by memoized DFS from the `invoke::<..closure#N>` root that
  `measure.rs` calls for each operation, i.e. exactly the subtree the paint
  harness measures.

Validation of the method:

- C++ frames agree exactly with GCC's own `-fstack-usage` records, e.g.
  `PqcoreKeyService::mldsa_keygen` 5,104 B, `verify_lms` 4,336 B,
  `slhdsa_sign` 208 B.
- Reconstructed worst paths agree with the qemu runtime high-water within
  0.3% for most operations (e.g. ML-DSA-87 keygen 124,224 vs 124,212 measured;
  FN-DSA-1024 keygen 296,080 vs 296,068; HQC-256 decaps 169,152 vs 169,516),
  and with the RV64 measurements too (ML-DSA-87 keygen 124,448 vs 124,440).
  The largest deviation is FN-DSA sign (282,960 reconstructed vs 286,540
  measured, 1.3%): the runtime takes a retry branch the static worst path does
  not model.
- A full qemu run of the rebuilt image reproduced the documented numbers byte
  for byte for the rows quoted above (`stack op ML-DSA-87 sign: 0x0002f124`,
  `stack op HQC-256 decaps: 0x0002962c`, ...), and the whole-boot high-water
  `0x0000bc74 of 65536`.

So: documented number = qemu measurement = static reconstruction, three
independent views of the same stack.

### 2.3 Limits of the method

- Static worst path is an upper bound only for the paths the compiler emitted;
  runtime-dependent retry loops can go deeper (FN-DSA sign).
- Indirect calls that cannot be resolved are counted but not followed; they
  are listed per function by the tool.
- No red zone exists on RISC-V; the analysis assumes no dynamic alloca, which
  `check_stack_budget.py` enforces for the C++ side and Rust does not emit.
- The measurement harness itself has caller buffers in `pqfw_shim_measure_all`
  (`measure.rs:291-300`: pk 8 KiB, sk 8 KiB, sig 18 KiB, ek/dk 8 KiB, ct
  16 KiB); they sit *above* the painted region and are not part of any per-op
  number. The per-op numbers are the op subtree below `measure`.

## 3. Stack breakdown per over-budget operation

All numbers are RV32IMAC bytes. "Measured" is the qemu high-water from
[ALGORITHM_DEMONSTRATION.md §10.4](../ALGORITHM_DEMONSTRATION.md) (reproduced
in this worktree). "Reconstructed" is the static worst path. Frames are listed
largest first; a frame named `invoke::<closure#N>` is the operation body
itself (the shim and the whole PQCore call tree below it were inlined into
that one function), so its byte count is the sum of every inlined local.

### 3.1 ML-DSA

| Operation | Measured | Reconstructed | Dominating frames (bytes) |
| --- | ---: | ---: | --- |
| ML-DSA-44 keygen | 116,948 | 116,960 | op body 106,608; `matrix_times_vector<MlDsa44>` 8,256; `pointwise_accumulate` 2,096 |
| ML-DSA-44 sign | 188,180 | 188,192 | op body 177,840; `matrix_times_vector<MlDsa44>` 8,256; `pointwise_accumulate` 2,096 |
| ML-DSA-65 keygen | 121,188 | 121,200 | op body 110,848; `matrix_times_vector<MlDsa65>` 8,256; `pointwise_accumulate` 2,096 |
| ML-DSA-65 sign | 190,564 | 190,576 | op body 180,224; `matrix_times_vector<MlDsa65>` 8,256; `pointwise_accumulate` 2,096 |
| ML-DSA-87 keygen | 124,212 | 124,224 | op body 113,856; `matrix_times_vector<MlDsa87>` 8,272; `pointwise_accumulate` 2,096 |
| ML-DSA-87 sign | 192,804 | 192,816 | op body 182,448; `matrix_times_vector<MlDsa87>` 8,272; `pointwise_accumulate` 2,096 |
| ML-DSA-87 verify (fits) | 47,236 | 47,248 | op body 7,280; `<MlDsa87 as Signature>::verify` 33,072; `recompute_w1` 4,208; `rej_ntt_poly` 1,760; `keccak_f1600` 928 |

The verify row is the reference: verify already expands `A` entry by entry and
never materialises the matrix, which is why it is 4x cheaper than sign.

### 3.2 SLH-DSA

| Operation | Measured | Reconstructed | Dominating frames (bytes) |
| --- | ---: | ---: | --- |
| SLH-DSA-128f sign | 77,880 | 77,472 | op body 67,648; `wots::pk_gen<128f>` 5,280; `sign_digest<128f>` 3,424; `xmss::node_inner` 208; `tweakable` 384; `sha2::compress256` 176 |

### 3.3 FN-DSA

| Operation | Measured | Reconstructed | Dominating frames (bytes) |
| --- | ---: | ---: | --- |
| FN-DSA-512 keygen | 291,972 | 291,984 | op body 15,376; `keygen::solve_ntru` 214,672; `solve_ntru_binary_depth0` 61,552 |
| FN-DSA-512 sign | 178,988 | 175,840 | op body 174,208; `Prng::init` 704; `keccak_f1600` 928 |
| FN-DSA-1024 keygen | 296,068 | 296,080 | op body 19,472; `solve_ntru` 214,672; `solve_ntru_binary_depth0` 61,552 |
| FN-DSA-1024 sign | 286,540 | 282,960 | op body 281,328; `Prng::init` 704; `keccak_f1600` 928 |

For FN-DSA, recursion is *not* the problem: `ff_sampling_dyntree` recurses to
depth `logn` but passes its working slices down (`sign.rs:64-144`), so each
level adds only scalars. The bytes are i128 fixed-point arrays (§4.3).

### 3.4 HQC

| Operation | Measured | Reconstructed | Dominating frames (bytes) |
| --- | ---: | ---: | --- |
| HQC-128 keygen | 101,772 | 101,472 | op body 4,656; `pke::keygen` 29,824; `HqcKernel::mul` 65,968 |
| HQC-128 encaps | 122,060 | 121,760 | op body 11,296; `pke::encrypt` 44,208; `HqcKernel::mul` 65,968 |
| HQC-128 decaps | 159,468 | 159,168 | op body 4,624; `kem::decaps` 44,288; `pke::encrypt` 44,208; `HqcKernel::mul` 65,968 |
| HQC-192 keygen | 106,380 | 106,016 | op body 9,200; `pke::keygen` 29,824; `HqcKernel::mul` 65,968 |
| HQC-192 encaps | 133,500 | 133,136 | op body 22,672; `pke::encrypt` 44,208; `HqcKernel::mul` 65,968 |
| HQC-192 decaps | 164,076 | 163,712 | op body 9,168; `kem::decaps` 44,288; `pke::encrypt` 44,208; `HqcKernel::mul` 65,968 |
| HQC-256 keygen | 111,836 | 111,472 | op body 14,656; `pke::keygen` 29,824; `HqcKernel::mul` 65,968 |
| HQC-256 encaps | 147,116 | 146,752 | op body 36,288; `pke::encrypt` 44,208; `HqcKernel::mul` 65,968 |
| HQC-256 decaps | 169,516 | 169,152 | op body 14,608; `kem::decaps` 44,288; `pke::encrypt` 44,208; `HqcKernel::mul` 65,968 |

### 3.5 What the breakdown says

- The largest single frame in the whole image is FN-DSA keygen's
  `solve_ntru_intermediate` inlined into `solve_ntru` (214,672 B).
- The second largest is FN-DSA sign's body (281,328 B at N=1024) - one
  function, no calls into the algorithm.
- HQC's `mul` kernel is 65,968 B all by itself - more than the whole 64 KiB
  floor, and it is called from every HQC operation.
- ML-DSA's keygen/sign bodies are 106-182 KiB of inlined locals.
- SLH-DSA sign is the only over-budget operation whose biggest block is a
  *single named buffer* that is 2.9x larger than the signature it protects.

## 4. Where the bytes actually go

### 4.1 Class A - arrays sized by parameter maxima, not the parameter set

**ML-DSA.** `Poly = [i32; N]` = 1,024 B (`pqcore-mldsa/src/ntt.rs:9`). The
engine declares `MAX_K = 8`, `MAX_L = 7`, `MAX_MATRIX = 56`
(`pqcore-mldsa/src/engine.rs:20-22`) and allocates them for *every* parameter
set:

- `let mut matrix = [zero_poly(); MAX_MATRIX];` - 57,344 B, at
  `engine.rs:312` (keygen) and `engine.rs:503` (sign). ML-DSA-44 only needs
  K*L = 16 polys (16 KiB).
- `SignWork` (`engine.rs:438-451`): s1 `MAX_L`, s2 `MAX_K`, t0 `MAX_K`,
  s1_hat `MAX_L`, s2_hat `MAX_K`, t0_hat `MAX_K` = 46 polys = 47,104 B.
- `SignAttemptWork` (`engine.rs:941-955`): y `MAX_L`, w `MAX_K`, w1 `MAX_K`,
  c_hat 1, z `MAX_L`, w0 `MAX_K`, cs2_all `MAX_K`, ct0 `MAX_K`, hint `MAX_K`
  = 63 polys = 64,512 B.
- `encode_keypair` allocates `t1` and `t0` as `ScrubPolys::<MAX_K>`
  (`engine.rs:720-721`) = 16,384 B even for ML-DSA-44.

Direct evidence that the maxima, not the parameter set, set the cost: the
measured spread between ML-DSA-44 and ML-DSA-87 keygen is only 7,264 B
(116,948 -> 124,212), while K*L grows by 40 KiB. The arrays are simply the
same size for all three sets.

**SLH-DSA.** `MAX_SIGNATURE = 49_856`
(`pqcore-slhdsa/src/util.rs:14`), and `engine::sign` allocates it for the
redundant recompute-and-compare:

```rust
let mut redundant = [0_u8; MAX_SIGNATURE];   // engine.rs:183
```

SLH-DSA-128f's signature is 17,088 B. The same MAX pattern exists for
`MAX_WOTS_LEN * MAX_N` (67 * 32 = 2,144 B, `wots.rs:87,93`),
`MAX_FORS_TREES * MAX_N` (1,120 B, `fors.rs:296`) and hash padding
`SecretBytes::<MAX_BLOCK>` (128 B, `hashing.rs:348`). `MAX_N = 32` while
128f's n = 16.

**HQC.** `MAX_VEC_BYTES = 7205` (`pqcore-hqc/src/poly.rs:15`) is HQC-256's
vector size; HQC-128 needs 2,209 B and HQC-192 4,482 B. Every
`SecretBytes::<MAX_VEC_BYTES>` in `pke::encrypt` (6 of them,
`pke.rs:147-154`), `pke::decrypt` (`pke.rs:218-220`), `code::decode` and the
kernel is sized for HQC-256. `MAX_WORDS = 901` (`params.rs:12`) and
`MAX_N1N2_BYTES = 7200` (`params.rs:14`) are likewise maxima.

### 4.2 Class B - multiplicative big-integer scratch in one frame

**HQC `mul`** (`kernel.rs:190`), the single biggest kernel frame (65,968 B):

- `WordBuffers` (`kernel.rs:111-115`): `left`, `right`, `product`, each
  `[u64; MAX_WORDS]` = 901 * 8 = 7,208 B -> 21,624 B.
- `MulWork` (`mul.rs:22-25`): `unreduced: [u64; MAX_WORDS * 2]` = 14,416 B,
  `scratch: [u64; MAX_WORDS * 4 + 128]` = 29,856 B -> 44,272 B.
- `21,624 + 44,272 = 65,896`, plus the frame overhead = 65,968 B.

**HQC `pke::keygen`** (`pke.rs:40`) holds `y`, `x`, `h`, `s` and more,
`[u8; 7205]` each: 29,824 B.

**FN-DSA keygen.** `MAX_PRODUCT = 2304` (`keygen.rs:38`) of `u32` = 9,216 B
per array. `solve_ntru_intermediate` (`keygen.rs:652-685`) allocates at least
`fd`, `gd`, `fg` (2x size), `ft`, `gt`, `big_f`, `big_g`, `t1`, `ft_reduced`,
`gt_reduced`: 11 arrays, ~110 KiB, and calls `make_fg` -> `make_fg_step`
(`keygen.rs:409-428`) which adds 5 more (~49 KiB). That is the 214,672 B
frame.

### 4.3 Class C - wide scalar element types

**FN-DSA** uses `pub type Fp = i128;` (`fp.rs:42`) - 16 bytes per element.
`do_sign` (`sign.rs:201-212`) holds nine `[Fp; N]` arrays plus
`scratch: [Fp; 4096]`; at N = 1024 that is 9 * 16 KiB + 64 KiB = 208 KiB
before `accumulator`, `tx`, `ty`, `s1`, `candidate` (~52 KiB) - the measured
281,328 B body. `ff_sampling_dyntree` recursion adds only scalars.

### 4.4 Class D - per-call hash state (small)

Keccak state is `[u64; 25]` = 200 B plus buffers (`pqcore-hash/src/keccak.rs`),
SHA-256 state is 8 words + a 64-byte block (`sha2.rs:297-299`), and the biggest
hash frame on any path is `keccak_f1600` at 928 B. Hash state is *not* a
driver of any over-budget operation: it is 1-3% at most. The one hash-related
cost that matters is SLH-DSA's `MAX_BLOCK` padding and the PRF buffers, which
are hundreds of bytes.

### 4.5 Class E - recursion

Only FN-DSA's `ff_sampling_dyntree` (`sign.rs:64`) and the `solve_ntru*`
chain are recursive/iterative in a way that could nest. The reconstruction
shows the recursion adds no large arrays per level (each level slices the
caller's `tmp`), and `solve_ntru_intermediate` is a single frame, not a
recursive one. Deep recursion is not a significant cost anywhere in this
image.

## 5. Reduction options per class

Savings are estimates unless the array size is exact (then arithmetic is
shown). Every option must be re-measured; the plan never admits an operation
on an estimate (§7).

### 5.1 Parameter-size the buffers (Class A)

Use const generics (`ScrubPolys<P::K>`, `[Poly; P::K * P::L]`) or shape-driven
slicing into a max buffer (HQC already has `Shape` with runtime `n`).

| Algorithm | Change | Saving 44/128 | Saving 65/192 | Saving 87/256 |
| --- | --- | ---: | ---: | ---: |
| ML-DSA matrix | `MAX_MATRIX` -> `K*L` | -40 KiB | -26 KiB | 0 |
| ML-DSA SignWork | `MAX_L/MAX_K` -> `P::L/P::K` | -22 KiB | -12 KiB | 0 |
| ML-DSA SignAttemptWork | same | -30 KiB | -12 KiB | 0 |
| ML-DSA encode t1/t0 | `MAX_K` -> `P::K` | -8 KiB | -4 KiB | 0 |
| SLH-DSA redundant signature | `MAX_SIGNATURE` -> actual | -32,768 B (128f) | - | - |
| HQC vectors | `MAX_VEC_BYTES` -> `n/8` | -69% per vector | -38% per vector | 0 |
| HQC mul words | `MAX_WORDS` -> `n/64` | -69% (65,968 -> ~20 KiB) | -38% | 0 |

Side effects: const generics increase monomorphization (code size) - the RV32
image is 152,824 B of text today and a per-set instantiation of the whole
ML-DSA engine for 3 sets could grow it noticeably. The HQC shape is already a
runtime value, so its change is a slicing change, not new monomorphization.

### 5.2 Stream instead of materialise (Class A/B)

**ML-DSA matrix A.** Verify already does exactly this at
`engine.rs:1088-1105`:

> "Expand one entry of A on the fly. Each entry is consumed exactly once here,
> so storing the whole matrix only to read it back would waste k x l
> polynomial slots of stack."

Applying it to keygen and sign removes the 57,344 B matrix (87), 57,344 (65),
57,344 (44) from every path. Cost: A is re-expanded per attempt in sign (one
SHAKE per (row, column) instead of once), i.e. more hash work - on the
accelerator HAL that cost is small; in software it is a real slowdown. This is
the single highest-value stack change in the whole plan.

**SLH-DSA redundant signature.** Instead of `[u8; MAX_SIGNATURE]`,
parameter-size it (needs generic const expressions, unstable) or compare the
recomputed signature chunk-by-chunk against the first one (needs a PQCore API
that accepts a comparator sink). Exact saving for 128f: 32,768 B.

**HQC.** The n-bit vectors are inherent to the algorithm; only the MAX
sizing can be streamed. Limited.

### 5.3 Reuse and alias buffers (Class B/C)

- ML-DSA sign: `s1`, `s2`, `t0` are dead once `s1_hat`, `s2_hat`, `t0_hat`
  exist - NTT in place and drop the originals: -23 KiB (87). `y` is dead after
  `z` - compute `z` into `y`: -7 KiB. `w0`/`cs2_all`/`ct0` lifetimes are
  disjoint in `finish_attempt` - alias: -16 KiB. Estimated -30 to -46 KiB for
  ML-DSA-87 sign.
- ML-DSA keygen: `t` is dead after `encode_keypair` copies t1/t0 - reuse it
  for the second encode buffer: -8 KiB.
- FN-DSA `do_sign`: `b01/b10` are only used to build `g00/g01/g11` and
  `tx/ty`; overwrite them. `t0/t1` can share storage with `tx/ty`.
  `scratch` is `4n` but the sampler uses at most `4n` slices of it - shrinking
  it is a PQCore algorithm change with correctness risk. Estimated -48 KiB
  (three 16 KiB arrays at N=1024).
- FN-DSA keygen `solve_ntru_intermediate`: `fd/gd` are consumed into
  `ft/gt`; `ft_reduced/gt_reduced` can reuse `ft/gt`; `fg` could be caller
  scratch. Estimated -20 to -40 KiB of the 214,672 B frame.
- HQC `pke::encrypt`: `tmp` can alias `e` after the last use: -7 KiB.

Side effects: aliasing is where correctness bugs live; each change needs the
existing roundtrip + tamper tests and a differential run against the current
build. It also makes zeroization subtle (two secrets sharing one slot must be
wiped once, not twice with an early-exit).

### 5.4 Static scratch arena instead of stack

A fixed `.bss` arena (no heap, no allocator symbols) that the shim uses for the
big scratch structures. Two designs:

1. **Compile-time union (recommended).** `static SCRATCH: Scratch` where
   `Scratch` is a `union`/enum of per-family scratch structs. No allocator, no
   runtime state, every field statically sized; `check_no_heap.py` passes
   untouched (it forbids `malloc` symbols and calls, not static arrays).
2. **LIFO bump allocator.** Cheaper to extend but is dynamic allocation in
   spirit; would need a carve-out in the no-heap rule. Not recommended.

Numbers: to run every measured op on a 64 KiB stack, the arena must hold the
largest op's working set minus what stays on the stack. FN-DSA-1024 keygen
measures 296,068 B, so ~232 KiB above a 64 KiB stack, plus margin -> **256 KiB
arena** admits everything; **128 KiB** admits HQC-256 decaps (~110 KiB
working set); **160 KiB** admits ML-DSA-87 sign (~133 KiB). A 64 KiB arena
admits nothing new (HQC `mul` alone is 66 KiB).

Full consequences are analysed in §6.2. The short version: the arena is *not*
cheaper in RAM than a bigger stack - 64 KiB stack + 256 KiB arena = 320 KiB,
the same as a 320 KiB stack - it only buys a hard 64 KiB stack bound. It is
worth it only on a part that has >= 192 KiB SRAM but must keep the stack
region small (MPU limits, certification of a fixed stack bound, ISR
isolation). For a part with 512 KiB SRAM, a 320 KiB stack is strictly simpler.

### 5.5 Caller-provided scratch buffers

Extend the C ABI with `(scratch: PqcoreBuffer)` on the large entry points
(ABI 2). The firmware owns the arena or a stack buffer and passes it.
Pros: PQCore stays reentrant and stateless; the shim's stack guard becomes a
scratch-size check; tests can pass poisoned scratch. Cons: ABI break (the
`PqcoreEngineApi` table grows, `docs/ABI_AUDIT.md` and `include/pqfw/abi`
change); every caller must size per op; a wrong size is caller memory
corruption (normal for a C ABI, but the current API derives all sizes from
`$sk_n`/`$sig_n` constants). This is the cleanest long-term design if the
arena is adopted.

### 5.6 Kernel/accelerator offload

The firmware HAL already exposes `keccak_permute`, the Keccak sponge, and
`ntt_mlkem`/`ntt_mldsa` (`include/pqfw/hal/accelerator.hpp`,
`src/hal/accelerator.cpp`), and `MlDsaKernel`/`SlhDsaKernel` are the
PQCore-side seams (`sign_with_kernel`, `verify_with_kernel`). What it buys
for stack:

- NTT temporaries (`ntt.rs` ~1 KiB), Keccak (`keccak_f1600` 928 B), sampling
  hashers: **1-3 KiB per op**, not decisive.
- It does not remove the polynomial arrays: those are algorithm state held by
  the caller, not kernel scratch. A bigger win requires an accelerator that
  owns polynomial storage and computes `A*s` itself - that is a new
  execution model, and the CSR stub has no datapath today
  ([RTL_COSIM_AND_ACCELERATION.md](../RTL_COSIM_AND_ACCELERATION.md) items 10
  and its honest limit).

So: offload is the right answer for *time* and for a future "run ML-DSA sign
on the accelerator" model, but with today's HAL it is not a stack-budget
solution. ADR 0008 already says the accelerator datapath is preferred for
constrained platforms - this plan agrees, and records that it does not exist
yet.

### 5.7 Compile-time frame tuning

- `opt-level`: `-Oz`/`-Os` may reduce inlining and split scopes, which can
  *increase* the worst path (separate frames are additive, inlined scopes can
  share slots). Not measured here; must be measured per op if tried.
- `#[inline(never)]` on a function holding a huge array can make it worse for
  the same reason. The only reliable tuning is source-level: end a big
  array's lifetime before the next one starts (scope blocks), or don't
  allocate it at all (5.1/5.2).
- `codegen-units = 1` and LTO are already on (`Cargo.toml` release profile).

Conclusion: there is no compiler flag that removes a live 57 KiB array. Frame
tuning is a last-percent tool, not a class solution.

## 6. Constraints: no heap, CSP, zeroization, fault model, MPU/PMP

### 6.1 The no-heap rule

Enforced three ways: `.heap*`/`.malloc*` discarded and `ASSERT(!DEFINED(malloc))`
in every linker script, and `scripts/check_no_heap.py` scanning ELF symbols,
sections and source (`malloc|calloc|realloc|free(`, `<memory>`, `<new>`).
A static arena of plain arrays passes all three. A bump allocator also passes
the symbol scan but violates the rule's intent; the plan therefore recommends
the compile-time union if an arena is adopted.

### 6.2 Static arena: full consequence analysis

| Property | Stack today | Static arena |
| --- | --- | --- |
| Secrets lifetime | `Scrub*` RAII types zeroize on Drop, every normal exit | must add an RAII guard over the arena; a `longjmp`/fault bypasses it exactly as it bypasses Drop today |
| Zeroization on fault/tamper | `ZeroizeController` walks registered regions (`zeroize_controller.hpp:20-40`); the stack is not registered, but it is dead after reset and reused | arena must be registered as a zeroize region (id) or it keeps secrets across reset; `kMaxZeroizeRegions = 16` has room; `zeroize_all` is 3-pass AA/55/00 + read-back (`zeroize_controller.hpp` header comment), so wiping 192 KiB costs ~768 KiB of volatile accesses per event |
| Residual secrets between calls | stack slots are overwritten by the next call | arena holds the last op's secrets until the next op or a zeroize - explicit wipe at op end is mandatory |
| Reentrancy | inherently reentrant (separate frames) | **not reentrant**; an ISR or nested crypto call corrupts it. Needs an in-use flag that fails closed, and the invariant "PQCore is called only from thread/boot context" |
| Fault isolation | guard page above the stack catches upward overrun; downward underflow runs into CSP (see 6.4) | an arena overrun is a plain `.bss` corruption unless the arena has its own MPU/PMP region and canary; the stack guard does not protect it |
| MPU/PMP | stack region only | needs its own region (power-of-two on ARM MPU; TOR on RV32 PMP can be exact), RW and **no-execute** |
| CSP placement | intermediates live on the stack (also outside `.csp_ram`) | intermediates live in `.bss`; the 16 KiB CSP region cannot hold a 192 KiB arena, so this *weakens* the "secrets in CSP" story: the arena must be treated as a second CSP with the same zeroize/tamper rules, not as ordinary memory |
| RAM | 64 KiB stack + op working set on stack | 64 KiB stack + arena; equal total to a big stack, but the stack bound is hard |

Verdict: the arena is a legitimate option only when the platform has enough
SRAM for the arena but the *stack* must stay at the floor. It is not a way to
save RAM.

### 6.3 Per-platform budget plumbing

Raising a platform budget is not just a linker constant:

- `include/pqfw/config.hpp` has `kStackBudgetBytes = 64 KiB` and
  `MpuPolicy::validate` rejects a stack region larger than it
  (`src/fault/mpu_policy.cpp:59`).
- `linker/*.ld`: `qemu_riscv32.ld`/`qemu_riscv64.ld` assert
  `_stack_budget == 0x10000` (lines 23-24, 125-128); `host_sim.ld` and
  `qemu_arm_mps2.ld` assert `_stack_size == 0x10000`.
- `rust/pqcore_rv32_shim/src/stack.rs:17` hardcodes
  `STACK_BUDGET_BYTES = 65_536` and the whole `need` table assumes it; the
  guard caps available stack at it (`stack.rs:333-338`).
- `Makefile.pqfw:439` passes `--budget 65536` to the checker.

All four must take one generated per-platform value, with the floor asserted
everywhere.

### 6.4 Fault model and MPU/PMP layout

Current RV32 layout (product image, from the map):

```text
0x80000000 .text 152,824
0x800254f8 .rodata 21,796
0x8002aa20 .data 57,864
0x80038c28 .bss 336
0x80038d80 .csp_ram 16,384   (_scsp .. _ecsp)
0x8003cd80 .stack 65,536     (_sstack .. _estack)
0x8004cd80 .canary 4,096     (_scanary_start .. _scanary_end)
```

PMP has six locked TOR entries (`bsp/qemu_riscv32/pmp.cpp`): RWX below
`.rodata`, `.rodata` read-only, data/bss + CSP RW, stack RW, guard no-access.
Two consequences matter for this plan:

1. **The guard is above the stack.** The stack grows *down* toward the CSP
   region (`_sstack == _ecsp`), so a stack overflow underflows into CSP and
   is not caught; the guard catches upward overruns only. This is admitted in
   [RTL_COSIM_AND_ACCELERATION.md](../RTL_COSIM_AND_ACCELERATION.md) item 11.
   Running 296 KiB operations on any stack makes this more important: add a
   no-access guard page *below* the stack (4 KiB) or reorder CSP above the
   stack.
2. **The MPU on Cortex-M3 cannot map a 320 KiB stack as one region.**
   `MpuPolicy::add_region` requires power-of-two size and alignment
   (`mpu_policy.cpp:11-16, 36-41`), so a 320 KiB stack needs a 512 KiB region
   (or nested subregions), and the `region.id == 1` size cap at line 59 must
   change. On RV32 PMP (TOR) any size works.

Fault response (from [FAULT_MODEL.md](../FAULT_MODEL.md)): every fault except
watchdog/none zeroizes and resets. If a budget is raised or an arena added,
the fault path must still zeroize all secrets: the arena registration is what
makes that true; a larger stack needs no change (it is not registered).

## 7. Decision matrix

Verdicts use the admission rule from the shim: measured need + 512 B wrapper
allowance + 1,024 B guard margin <= budget. "Fits 64" means <= 64,000 B
*after* the listed reductions, not today. Estimates are marked `*`.

| Operation | Measured RV32 | Best option | Est. residual | Verdict |
| --- | ---: | --- | ---: | --- |
| ML-DSA-44 keygen | 116,948 | stream A (-56 KiB) + parameter-size work arrays (-19 KiB*) | ~40 KiB | fits 64 |
| ML-DSA-65 keygen | 121,188 | same (-56, -10*) | ~54 KiB | fits 64 |
| ML-DSA-87 keygen | 124,212 | stream A + reuse `t` for encoding (-8*) | ~59 KiB | conditional 64 (must re-measure) |
| ML-DSA-44 sign | 188,180 | parameter-size (-92*) + stream A (-56) + alias (-30*) | <= 40 KiB | conditional 64 |
| ML-DSA-65 sign | 190,564 | parameter-size (-24*) + stream A (-56) + alias (-30*) | ~80 KiB | per-platform 128 KiB |
| ML-DSA-87 sign | 192,804 | stream A (-56) + alias (-30*) | ~107 KiB | per-platform 128 KiB |
| SLH-DSA-128f sign | 77,880 | parameter-size/chunk the redundant signature (-32,768 exact) | 45,112 | fits 64 |
| FN-DSA-512 keygen | 291,972 | arena or refactor solve_ntru | ~292 KiB | per-platform 320 KiB or arena |
| FN-DSA-512 sign | 178,988 | arena or Fp/aliasing refactor | ~179 KiB | per-platform 256 KiB or arena |
| FN-DSA-1024 keygen | 296,068 | arena or refactor | ~296 KiB | per-platform 320 KiB or arena |
| FN-DSA-1024 sign | 286,540 | arena or Fp/aliasing refactor | ~287 KiB | per-platform 320 KiB or arena |
| HQC-128 keygen | 101,772 | per-set sizing (-45*) | ~57 KiB | conditional 64 |
| HQC-128 encaps | 122,060 | per-set sizing (-45*) | ~77 KiB | per-platform 128 KiB |
| HQC-128 decaps | 159,468 | per-set sizing (-60*) | ~100 KiB | per-platform 128 KiB |
| HQC-192 keygen | 106,380 | per-set sizing (-25*) | ~81 KiB | per-platform 128 KiB |
| HQC-192 encaps | 133,500 | per-set sizing (-25*) | ~108 KiB | per-platform 128 KiB |
| HQC-192 decaps | 164,076 | per-set sizing (-35*) | ~129 KiB | per-platform 256 KiB (or 192 with a tighter margin) |
| HQC-256 keygen | 111,836 | arena / reuse | ~112 KiB | per-platform 128 KiB |
| HQC-256 encaps | 147,116 | arena | ~147 KiB | per-platform 256 KiB |
| HQC-256 decaps | 169,516 | arena | ~170 KiB | per-platform 256 KiB |

For reference, the operations that already fit (no action): ML-DSA verify
43,748-47,236; SLH-DSA keygen 7,464 / verify 21,784; all ML-KEM 10,276-19,604;
FN-DSA verify 9,588-16,228; LMS 11,896; HSS 17,352. The worst fitting op is
ML-DSA-87 verify at 72% of the floor.

## 8. Per-platform budgets and RAM cost

### 8.1 SRAM maps per platform (measured, this worktree)

Product images, sections as linked (`size -A`):

| Platform | text | rodata | data | bss | csp | stack | canary | total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `qemu_riscv32` | 152,824 | 21,796 | 57,864 | 336 | 16,384 | 65,536 | 4,096 | **318,836** |
| `qemu_riscv64` | 134,576 | (in text) | 32 | 120 | 0 | 65,536 | 0 | **200,264** |
| `host_sim` | 3,212 (ROM) | - | 0 | 0 | 0 | 65,536 | 0 | **65,536 RAM + 3 KiB ROM** |
| `qemu_arm_mps2` | 2,212 (FLASH) | - | 0 | 0 | 0 | 65,536 | 0 | **65,536 RAM** |

Declared memory: `qemu_riscv32`/`qemu_riscv64` RAM 1 MiB (the image claims 1 MiB
of qemu's default 128 MiB); `host_sim` RAM 192 KiB + CSP 16 KiB + canary 4 KiB +
ROM 64 KiB; `qemu_arm_mps2` FLASH 4 MiB + RAM 4 MiB.

The RV32 `.data` (57,864 B) is dominated by the command-session state
(`g_session`, 49,976 B) and the key service (`g_key_service`, 7,832 B); the
RV64 image links a smaller source list (no key service), hence no CSP content.

### 8.2 RAM cost of candidate budgets

Non-stack footprint = total - 65,536 (RV32: 253,300 B; RV64: 134,728 B).

| Platform | Region | 64 KiB | 128 KiB | 256 KiB | 320 KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| `qemu_riscv32` | 1,048,576 | 318,836 (free 729,740) | 384,372 (free 664,204) | 515,444 (free 533,132) | 580,980 (free 467,596) |
| `qemu_riscv64` | 1,048,576 | 200,264 (free 848,312) | 265,800 (free 782,776) | 396,872 (free 651,704) | 462,408 (free 586,168) |
| `host_sim` | 196,608 | 65,536 (free 131,072) | 131,072 (free 65,536) | **does not fit** (needs RAM >= 256 KiB + data) | **does not fit** (needs RAM >= 320 KiB; 384 KiB region gives 64 KiB margin) |
| `qemu_arm_mps2` | 4,194,304 | 65,536 | 131,072 | 262,144 | 327,680 (MPU region must be 512 KiB) |
| Physical part, code in flash (illustrative, incl. 4 KiB underflow guard) | part SRAM | 148,312 | 213,848 | 344,920 | 410,456 |

Physical-part arithmetic: non-stack SRAM = data/bss + CSP + canary + a 4 KiB
underflow guard = 57,864 + 336 + 16,384 + 4,096 + 4,096 = 82,776 B (using the
current RV32 image; a product image is smaller). So a 64 KiB floor needs a
~192 KiB SRAM part, 128 KiB a ~256 KiB part, 256 KiB a ~384 KiB part, 320 KiB
a ~512 KiB part. These are *minimum* numbers with zero margin; add the
project's margin (25% suggested) before selecting a part.

### 8.3 Budget table (current, 2026-12-30)

| Platform | Declared/current budget | Current measured evidence |
| --- | ---: | --- |
| `qemu_riscv32` | **65,536 B** | 123 measured ops, max 39,844 B (HQC-256 encaps); normal whole boot 45,844 B (`0xB314`); 19,692 B headroom |
| `qemu_riscv64` | **65,536 B** | 119 measured ops, max 40,312 B (HQC-256 encaps); normal whole boot 43,160 B (`0xA898`); 22,376 B headroom |
| `qemu_arm_mps2` | **65,536 B** | 117 measured ops in `stack_budget.json`, max 39,892 B (HQC-256 encaps) |
| `qemu_aarch64_virt` | **65,536 B** | 117 measured ops in `stack_budget.json`, max 40,344 B (HQC-256 encaps) |
| `host_sim` | **131,072 B** declaration (`enforce_budget: false`) | 44 measured rows, max ML-DSA-87 keygen 291,304 B on the harness's 2 MiB mmap stack; x86-64 indicator only |
| Product RV32/RV64 (part TBD) | **65,536 B floor** | No datasheet, so no raise is allowed (ADR 0008 decision 3); every measured shim operation fits the floor, so no raise is currently needed |

The temporary 327,680 B qemu budgets from the 2026-12-23 plan were lowered back
to 65,536 B after the 2026-12-27 refactor. The 64 KiB floor remains asserted in
every linker script.

## 9. Ordered implementation plan (historical plan and completion record)

The 2026-12-23 plan below was completed in two stages: the per-platform budget
plumbing and Rust-aware static gate on 2026-12-23, then the PQCore algorithm
stack reductions and caller-owned workspaces on 2026-12-27 (PQCore `main`,
workspace refactor `9c69537`). All measured operations now fit
the 64 KiB floor; the architecture-specific steps 2-6 are superseded history.

- [x] **Step 1 - platform plumbing and static gate.** `config/stack_budgets.txt`
  feeds `config.hpp`, all linker scripts, `stack.rs` and
  `check_stack_budget.py`; `check-stack` and `check-no-heap` pass per platform.
- [x] **Step 2 - SLH-DSA sign MAX_SIGNATURE frame removed.** Current SLH-DSA
  sign max is 13,156 B (RV32) / 13,864 B (RV64).
- [x] **Step 3 - ML-DSA streamed/parameter-sized work vectors.** Current
  ML-DSA keygen max is 16,772 B (RV32) / 17,192 B (RV64), sign max
  15,876/16,312 B, verify max 16,276/16,520 B.
- [x] **Step 4 - HQC per-set sizing/reductions.** Current HQC max is 39,844 B
  (RV32) / 40,312 B (RV64) at HQC-256 encaps.
- [x] **Step 5 - ML-DSA sign buffer reuse.** Current sign fits well under the
  floor on both targets.
- [x] **Step 6 - FN-DSA and ML-KEM workspaces.** FN-DSA keygen uses
  `KeygenWorkspace` (NTRU solver scratch moved off the stack, same algorithm,
  no heap, zeroized on drop); ML-KEM keygen/encaps/decaps use
  `MlKemKeygenWorkspace`/`MlKemEncapsWorkspace`/`MlKemDecapsWorkspace`. The RV
  shim leases static BSS (`SCRATCH` union, `lease_fndsa_*`, `lease_mlkem_*`)
  fail-closed and zeroizes on release. FN-DSA keygen is now 20,356/28,148 B
  (RV32) and 20,928/28,720 B (RV64). No per-platform budget raise is needed.

Verification for the current record: `python3 scripts/gen_stack_budget.py
--check`; `python3 scripts/ci/measure_budget.py --platform qemu_riscv32` and
`qemu_riscv64`; the RV32/RV64 measurement and normal qemu runs; and
`make -f Makefile.pqfw test-pqcore`.

## 10. What is not measurable here, and what hardware would unblock

Not measurable in this environment:

- **Real stack depth on silicon.** qemu has no caches, no branch prediction,
  no bus wait states, and no interrupts preempting the crypto path. The
  static worst path and the qemu high-water agree, but neither includes
  nested ISR frames on a real part.
- **Part selection.** No MCU is chosen, so there is no SRAM, flash, MPU region
  count, or datasheet number to justify any budget above the floor. Every
  number above 65,536 is either a qemu declaration or a conditional.
- **MPU behaviour on hardware.** `MpuPolicy::apply()` returns `kUnsupported`
  on the host; the Cortex-M3 MPU is not tested. Whether a 512 KiB stack region
  can be mapped with the part's MPU is unknown.
- **Fault injection.** The fault model is host-tested only; no physical
  glitch/laser campaign exists. Whether a raised budget or an arena changes
  real fault containment is unmeasured.
- **Timing/power side effects** of the extra SHAKE work in streamed ML-DSA
  sign, and of a bigger stack's SRAM footprint.
- **Compiler sensitivity.** `-Oz`/`-Os` frame effects are not measured; the
  numbers here are `-O2` + LTO.

What the plan needs from hardware:

1. A selected MCU (or secure element + MCU pair) with its reference manual:
   SRAM size, MPU/PMP region count and granularity, flash size, and whether
   code executes in place.
2. A board to run the RV32/RV64 images on real silicon, so the per-op matrix
   can be re-measured with real interrupts and a real entropy source.
3. An MPU/PMP validation on that part for the stack and CSP regions (and for
   an arena, if adopted).
4. Eventually, the PQForge accelerator datapath in RTL, which is the only path
   that removes the big working sets from firmware RAM rather than moving
   them between stack and `.bss`.

Until then, the floor of 64 KiB is the only budget that can be declared for a
physical product, and the qemu declarations above are emulation evidence, not
product budgets.

## Appendix A - Reproducing the numbers

```sh
# measurement images (no shadow header needed on the current tree)
make -f Makefile.pqfw firmware-riscv32-measure firmware-riscv64-measure
make -f Makefile.pqfw run-firmware-riscv32-measure
make -f Makefile.pqfw run-firmware-riscv64-measure
make -f Makefile.pqfw run-firmware-riscv32
make -f Makefile.pqfw run-firmware-riscv64

# authoritative baseline JSON and budget consistency
python3 scripts/gen_stack_budget.py --check
python3 scripts/ci/measure_budget.py --platform qemu_riscv64

# product images and SRAM maps
make -f Makefile.pqfw firmware-riscv32 firmware-riscv64 firmware-arm-cortexm3
riscv64-unknown-elf-size -A build-pqfw/rv32/pqfw_firmware_rv32.elf
riscv64-unknown-elf-size -A build-pqfw/rv64/pqfw_firmware_rv64.elf
arm-none-eabi-size -A build-pqfw/arm/pqfw_firmware_cortexm3.elf

# static budget gate
make -f Makefile.pqfw check-stack
```

The historical call-graph reconstruction (`/tmp/opencode/stack_analysis.py`
from the 2026-12-23 analysis) was not committed; its method is documented in
§2.2 for audit history only.

## Appendix B - Source references

| What | Where |
| --- | --- |
| ML-DSA MAX constants | `pqcore/crates/algos/pqcore-mldsa/src/engine.rs:20-22` |
| ML-DSA matrix (keygen/sign) | `pqcore-mldsa/src/engine.rs:312`, `:503` |
| ML-DSA work structs | `pqcore-mldsa/src/engine.rs:438`, `:941` |
| ML-DSA streaming precedent | `pqcore-mldsa/src/engine.rs:1088-1105` |
| ML-DSA Poly size | `pqcore-mldsa/src/ntt.rs:9` |
| SLH MAX_SIGNATURE | `pqcore-slhdsa/src/util.rs:14` |
| SLH redundant signature | `pqcore-slhdsa/src/engine.rs:183` |
| SLH WOTS/FORS arrays | `pqcore-slhdsa/src/wots.rs:87,93`; `fors.rs:296` |
| FN-DSA Fp = i128 | `pqcore-fndsa/src/fp.rs:42` |
| FN-DSA do_sign arrays | `pqcore-fndsa/src/sign.rs:201-212` |
| FN-DSA MAX_PRODUCT | `pqcore-fndsa/src/keygen.rs:38` |
| FN-DSA solve_ntru arrays | `pqcore-fndsa/src/keygen.rs:652-685` |
| HQC MAX sizes | `pqcore-hqc/src/params.rs:12,14`; `poly.rs:15` |
| HQC mul buffers | `pqcore-hqc/src/kernel.rs:111-115`; `mul.rs:22-25` |
| HQC pke buffers | `pqcore-hqc/src/pke.rs:147-154`, `:218-220` |
| Shim need table | `rust/pqcore_rv32_shim/src/stack.rs:26-315` |
| Shim guard | `rust/pqcore_rv32_shim/src/stack.rs:351-357` |
| Measure harness buffers | `rust/pqcore_rv32_shim/src/measure.rs:291-300` |
| MPU stack cap | `src/fault/mpu_policy.cpp:59` |
| RV32 PMP entries | `bsp/qemu_riscv32/pmp.cpp` |
| Zeroize controller | `include/pqfw/fips/zeroize_controller.hpp:20-40` |
| CSP vault | `src/app/command_session.cpp:155-156` |
| Linker stack asserts | `linker/qemu_riscv32.ld:23-24,125-128`; `host_sim.ld:18,86` |
| Static gate | `scripts/check_stack_budget.py` |
| Heap gate | `scripts/check_no_heap.py` |
