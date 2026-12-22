# FIPS boundary notes

Status: **no FIPS 140-3 claim of any kind.** The cryptographic boundary is
`pqcore-module` only, for now (locked roadmap decision 3). Firmware, HAL,
accelerator and OTP are outside it and are never described as approved. No
CMVP submission or certificate exists.

## Lifecycle state machine

Seven states, encoded as 32-bit constants from the architecture specification:

| State | Constant |
| --- | --- |
| PowerOn | `0x3C5A6996` |
| EarlyHwInit | `0x5AA5C33C` |
| IntegrityCheck | `0x69963C5A` |
| PreOpSelfTests | `0x9669A55A` |
| Operational | `0xA55A5AA5` |
| Zeroizing | `0xC33C9669` |
| ErrorLatched | `0x55AA33CC` |

The specification claims a minimum pairwise Hamming distance of at least 16.
The measured minimum of exactly these 32-bit constants is **12** (PowerOn vs
Operational); several pairs are 16 and the maximum is 28.

**Decision: the dual-rail encoding is the separation metric.** The FSM stores
`state` and `~state` together and validates both copies before interpreting any
event, so the code word that actually protects the state is 64 bits wide. Its
measured minimum pairwise distance is **24** (`2 x 12`), which meets the
specified target of 16. `min_state_hamming_distance()` still reports the raw
12, `min_dual_rail_hamming_distance()` reports 24, and both are asserted in
`tests/unit/test_fips.cpp` and at compile time in `fsm.hpp`. Keeping the
documented constants preserves traceability to the approved baseline; changing
them would trade that traceability for no gain, because a single fault can
corrupt only one rail.

Every transition is table driven (`src/fips/fsm.cpp`). An event with no entry
is a fault: the FSM becomes faulted and refuses further events. The
`service_executable` gate requires Operational, a consistent dual copy,
healthy entropy, passing integrity, no zeroize latch, and no FSM fault.

## Service indicator

64-bit field returned with every response:

```
bit 0      approved algorithm (1) / non-approved (0)
bits 1-7   operation status
bits 8-15  lifecycle state ordinal
bits 16-63 reserved, zero
```

The pqcore C ABI's one-byte `indicator` uses the opposite polarity
(0 = approved). `ServiceIndicator::from_pqcore_indicator` is the single
conversion point; both conventions are tested.

## Self tests

`fips::SelfTestSchedule` is a fixed table (CRC-32C KAT, SHA3 KAT, DRBG health,
entropy continuous health, CAST, PCT, integrity, boot measurement) with
periods and boot-required flags.

The pqcore binding is real in the host simulation: `CastRunner::run_engine`
runs pqcore's known-answer self tests and `PctRunner::run_engine` runs actual
keygen/sign/verify (ML-DSA-65) and keygen/encaps/decaps (ML-KEM-768) pairs. A
PCT mismatch latches `ErrorLatch` and requires a completed zeroization before
the latch can be cleared (`tests/unit/test_pqcore_binding.cpp`). The
freestanding image carries a null engine table and fails closed.

## Zeroization

`fips::ZeroizeController` walks a fixed table of regions, writing
`0xAA -> 0x55 -> 0x00` per byte through a volatile pointer, then verifies the
read-back. Any region that fails verification fails the whole walk closed.
`core::Zeroizing<T>` scrubs trivially copyable values on scope exit.

## What would be required for a claim

A validated module boundary, a frozen module version and operational
environment, SP 800-90B entropy evidence owned by `pqcore-entropy`, CMVP
testing, and a certificate. None exists.
