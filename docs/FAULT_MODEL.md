# Fault model

Status: host-simulation model and tests only. No fault-injection campaign has
been run on hardware, and no detection rate is claimed.

## Fault sources

`fault::FaultCode` is a bitmask: illegal instruction, load/store access,
stack overflow, canary, CFI, MPU, redundancy, watchdog, tamper, self-test,
boot verification, zeroize, unknown.

## Responses

`fault::FaultHandler` dispatches fail closed:

| Fault | Action |
| --- | --- |
| Watchdog | reset |
| None | halt |
| Everything else (including a CFI mismatch) | zeroize and reset |

The handler latches the fault in redundant inverted storage
(`latched_` + `~latched_`). A disagreement between the copies is itself a
fault that can never be cleared. Clearing requires a completed zeroization.

The fault layer may not include the FIPS layer (layer matrix), so the platform
binds an `IFaultResponder`.

## CFI token chaining

Critical sequences mix fixed step constants into a token and validate a final
constant. The mixer is `rotate_left(token ^ step, 7) + 0x9E3779B9`, which is
order sensitive; a plain XOR chain (as sketched in the architecture document)
cannot detect a swap of two steps because XOR is commutative. Skipped,
repeated, reordered, and forged step sequences are unit-tested.

## Redundant inverted comparison

- `fault::constant_time_redundant_equal` evaluates both the direct and the
  complemented comparison and requires both to agree.
- `fault::Redundant<T>` stores `value` and `~value`; a corrupted pair is never
  laundered back into a good value.

## Stack canary

A canary word derived from a nonce is written above the stack and checked on
scope exit with direct and inverted comparison; a mismatch traps. Stack
painting/measurement helpers support high-water tests against the 64 KiB
budget.

## MPU policy

Fixed region table: power-of-two sizes, size-aligned bases, no overlap, no
writable-and-executable region, stack region at most 64 KiB. Applying it on
the host reports `kUnsupported`; no MPU exists in simulation.

## Fault-injection tests

`tests/fault_inject/` covers: single-bit flips of every FIPS state constant,
corrupted dual-rail state, a stuck zeroize region, a torn OTP counter, a
corrupted error latch, and the replay window at 64-bit wrap. All of them
exercise the detection path, not a physical fault injection.
