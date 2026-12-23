# Entropy and DRBG

Status: draft. Host simulation and QEMU bring-up only. This document records
what the firmware does around entropy, what belongs to `pqcore-entropy`, and
what the sources in this repository actually prove.

Sources: `include/pqfw/crypto/drbg_manager.hpp`,
`src/crypto/drbg_manager.cpp`, `include/pqfw/crypto/entropy_manager.hpp`,
`src/crypto/entropy_manager.cpp`, `include/pqfw/hal/i_entropy.hpp`,
`bsp/qemu_riscv32/qemu_test_entropy.hpp`, `bsp/sim_host/sim_entropy.hpp`,
`include/pqfw/abi/pqcore_ffi.hpp`, `tests/unit/test_drbg.cpp`,
`tests/unit/test_crypto.cpp`, `src/app/main_loop.cpp` and
`bsp/qemu_riscv32/boot.cpp`.

## 1. Ownership boundary

The policy boundary is a locked roadmap decision: `pqcore-entropy` owns the
SP 800-90B startup and continuous health tests, SHAKE256 conditioning, the
DRBG, and the fail-latched adapter. The firmware:

- supplies raw bytes from the BSP behind `hal::IEntropy`;
- declares the source class and assessed bits to the module;
- enforces a reseed window and latches failures.

The firmware never conditions, whitens or stretches entropy, and has no
fallback RNG. `pqcore-entropy` is a separate component and is not in this
repository; nothing here assesses its health tests. How the module conditions
entropy and constructs its DRBG is not specified in this source; that policy
belongs to `pqcore-entropy`.

## 2. Entropy source contract

`hal::IEntropy` (`include/pqfw/hal/i_entropy.hpp`):

| Method | Contract |
| --- | --- |
| `get_bytes(ByteSpan)` | copies raw source bytes; must return `kEntropyFailure` rather than synthesize output when unhealthy |
| `health()` | health as assessed by the owning entropy policy layer |
| `min_entropy_bits_per_byte()` | declared assessed min-entropy per byte, 0..8; consumed by the declaration path, never computed here |
| `zeroize()` | scrubs driver-side buffered source material |

`EntropyHealth` values:

| Value | Name | Meaning |
| ---: | --- | --- |
| 0 | `kReady` | usable |
| 1 | `kNotSeeded` | no seed yet |
| 2 | `kStartupTestFailed` | SP 800-90B startup test failed |
| 3 | `kContinuousTestFailed` | continuous test failed |
| 4 | `kStalled` | source stalled |

The firmware only reads this enum. It does not run the tests that produce it;
the health value comes from whatever implements `IEntropy` (in tests, a
settable field; on hardware, the entropy policy layer).

## 3. Entropy manager

`crypto::EntropyManager` is the thin bus front end:

| Rule | Behaviour |
| --- | --- |
| empty request | returns success, not counted |
| request larger than `kMaxRequestBytes` (256) | `kOutOfRange`, driver not called |
| source not `kReady` | `kEntropyFailure`, never substitutes bytes |
| otherwise | `requests_++` (saturating at `0xFFFFFFFF`) and forwards to `get_bytes` |

`zeroize()` forwards to the source. There is no buffering, no whitening and no
stretching.

## 4. Source declaration

`EntropySourceDeclaration` is what the BSP tells the module:

```cpp
struct EntropySourceDeclaration {
  u8 source_class;
  u16 assessed_min_entropy_bits;
};
```

Source classes come from the pqcore ABI (`pqcore_ffi.hpp`, static-asserted
against the Rust-side macros):

| Value | Constant |
| ---: | --- |
| 0 | `kPqcoreEntropyClassOsCsprng` |
| 1 | `kPqcoreEntropyClassHardwareTrng` |
| 2 | `kPqcoreEntropyClassQrng` |
| 3 | `kPqcoreEntropyClassHybrid` |
| 4 | `kPqcoreEntropyClassTestMock` |

The header states explicitly that this is an **integrator declaration, not an
entropy assessment**: the class names come from the ABI and the assessed bits
are supplied by the platform owner.

## 5. DRBG manager

`crypto::DrbgManager` fronts the module boundary. Constants:

| Constant | Value | Meaning |
| --- | ---: | --- |
| `kReseedInterval` | 64 | generate requests allowed before a reseed is required (0 is invalid) |
| `kSeedBytes` | 48 | entropy drawn per instantiation/reseed |

### Instantiation / reseed

`initialize()` calls `reseed()`. A reseed does, in order:

1. if latched: `kFaultLatched`;
2. if the engine table lacks `module_instantiate_drbg` or
   `module_declare_entropy_source`: latch `kNotInitialized`;
3. if `source.health() != kReady`: latch `kEntropyFailure`;
4. draw 48 raw bytes through `EntropyManager::fill`; a failure latches its error;
5. `module_declare_entropy_source(module, source_class, assessed_bits)`;
   a non-OK result latches `kEntropyFailure`;
6. `module_instantiate_drbg(module, seed, 48)`, then zero the 48-byte seed
   buffer; a non-OK result latches `kEntropyFailure`;
7. on success: `reseeds_++`, `since_reseed_ = 0`, clear the reseed request,
   `initialized_ = true`.

The declaration is sent again on every reseed, not just once.

### Generate

`generate(out)`:

1. latched -> `kFaultLatched`;
2. not initialized -> `kNotInitialized`;
3. if a reseed was requested or `since_reseed_ >= 64`: reseed first (the
   reseed can fail and latch);
4. missing `module_random_bytes` -> latch `kNotInitialized`;
5. `module_random_bytes(module, out, len, &service)`; non-OK ->
   latch `kEntropyFailure`;
6. on success: `generated_calls_++`, `since_reseed_++`.

An empty request is not special-cased: it still calls the module and counts
toward the reseed window. (Contrast `EntropyManager::fill`, where an empty
request is a no-op.)

### Reseed window

The window is "at most 64 generate calls between reseeds, checked before the
draw". A trace with the test engine:

| Step | `reseeds` | `since_reseed` |
| --- | ---: | ---: |
| `initialize()` | 1 | 0 |
| `generate(32)` | 1 | 1 |
| `request_reseed()`; `generate(32)` | 2 | 1 |
| 63 more generates | 2 | 64 |
| 64th generate in the loop | 3 (reseeds first) | 1 |
| one more generate | 3 | 2 |

`request_reseed()` sets a flag consumed at the next `generate`; it is refused
with `kFaultLatched` after a latch.

### Failure policy

`latch(error)` sets `latched_ = true`, clears `initialized_`, calls
`source.zeroize()` and returns the triggering error. Every later operation
returns `kFaultLatched`; `initialize()` also refuses once latched, so the latch
is permanent for that object. Recovery means constructing a new manager (the
header's phrase "until a successful re-initialization" is not reachable
through the current API).

| Failure | Returned error | Latched |
| --- | --- | --- |
| source not `kReady` at reseed | `kEntropyFailure` | yes |
| engine entry point missing | `kNotInitialized` | yes |
| raw byte read fails (even if health says ready) | the read error | yes |
| `declare_entropy_source` rejects | `kEntropyFailure` | yes |
| `instantiate_drbg` rejects | `kEntropyFailure` | yes |
| `random_bytes` rejects | `kEntropyFailure` | yes |
| any later request after a latch | `kFaultLatched` | already latched |

The test `test_drbg_fail_closed` covers the health, missing-entry-point,
read-failure, instantiate and random-bytes rows, including a source that
reports `kReady` but fails every read, and checks in the read-failure case that
`zeroize()` was called on the source once. The declare-rejection path is not
exercised by the tests (`test_drbg.cpp` has no failing declare hook).

`health()` simply forwards `source_.health()`; it is the entropy source's
health, not a DRBG health status.

## 6. Test entropy sources

Two deterministic sources exist, both explicitly labelled test sources, not
random number generators and not fallbacks:

| Source | Used by | Default seed | Behaviour |
| --- | --- | --- | --- |
| `bsp::QemuTestEntropy` (`bsp/qemu_riscv32/qemu_test_entropy.hpp`) | QEMU RV32 bring-up and unit tests | `0xC0FFEE` | xorshift32; seed 0 becomes 1; health starts `kReady`; declares 8 bits/byte; `zeroize()` resets the state to 1 |
| `bsp::SimEntropy` (`bsp/sim_host/sim_entropy.hpp`) | host tests | `0x12345678` | same xorshift32 shape; settable health and seed |

`QemuTestEntropy` refuses to produce bytes when its health is not `kReady`
(returns `kEntropyFailure`), and exposes test controls `set_health`, `reseed`
and `bytes_served`. Two instances with the same seed produce identical bytes
(`test_qemu_test_entropy_source`), which is exactly why it is a test source.

QEMU models no TRNG, so the RV32 bring-up uses this source to exercise the bus
contract and the health gate only.

## 7. QEMU RV32 bring-up path

`pqfw_app_entropy_check(api, source)` in `src/app/main_loop.cpp`:

1. fills 32 bytes through `EntropyManager`;
2. declares `{kPqcoreEntropyClassTestMock, 256}`;
3. constructs a `DrbgManager` over the RV32 engine table, which has no DRBG
   entry points;
4. requires `initialize()` to return `kNotInitialized` **and** the manager to
   be latched, otherwise returns `kPolicyDenied` / `kFaultLatched`.

The BSP reports `entropy: test source OK, DRBG fail-closed: PASS` only for that
fail-closed outcome. It is a negative test, not evidence that a DRBG works on
RV32.

## 8. Security rules

- No fallback RNG and no firmware-side conditioning: entropy either comes from the declared source through the module, or the operation fails.
- Any unhealthy source, failed read, failed module call or exhausted window latches the manager and zeroizes the source's driver state.
- The 48-byte seed buffer is zeroized after it is handed to the module.
- Reseeds are bounded (every 64 draws at most) and can be forced.
- The assessed entropy bits are a declaration by the integrator, not a measurement.

## 9. Non-claims

- No entropy assessment or SP 800-90B result is claimed; the health tests,
  conditioning and DRBG live in `pqcore-entropy`, which is not in this
  repository.
- The qemu and host sources are deterministic xorshift streams: they have no
  entropy and must never be used for real keys.
- The QEMU RV32 image runs the DRBG only in its fail-closed negative test; no
  working DRBG instantiation is demonstrated there.
- No hardware TRNG, noise source or health test was measured or modelled.
- No FIPS 140-3, CC, EUCC or MISRA compliance is claimed.
