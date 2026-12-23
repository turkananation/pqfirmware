# Key hierarchy and CSP handling

Status: draft. Host simulation only. This document separates what is
implemented and tested in this repository from what is design intent or
blocked on hardware. It does not claim any key-management certification.

Sources: `include/pqfw/crypto/key_slot_table.hpp`,
`src/crypto/key_slot_table.cpp`, `src/crypto/` (journal, state store, DRBG,
entropy), `include/pqfw/hal/`, `include/pqfw/core/zeroize.hpp`,
`include/pqfw/fips/zeroize_controller.hpp`, `include/pqfw/abi/pqforge_hal_regs.hpp`
and the vendored `include/pqfirmware/vendor/pqforge_hal_regs.hpp`,
`bsp/sim_host/sim_mmio.*`, `bsp/sim_host/sim_tamper.hpp`, `linker/host_sim.ld`,
`src/fault/mpu_policy.cpp`, `docs/MEMORY_MAP.md`,
`docs/FIRMWARE_REQUIREMENTS.md` sections 2.4 and 4, and
`docs/HARDWARE_EVIDENCE.md`.

## 1. Overview

The firmware handles key material in four separate mechanisms:

| Mechanism | What it holds | Where |
| --- | --- | --- |
| `KeySlotTable` | key *identity metadata*: handle, algorithm, state | RAM |
| MMIO key vault (schema window) | key words, staged and committed by register writes | host simulation only |
| CSP linker region | critical security parameters placed in `.csp_ram` | 16 KiB at `0x20040000` |
| Zeroization | scrubbing and verification of secret buffers | `core/zeroize.hpp`, `fips/zeroize_controller.hpp` |

The intended long-term hierarchy (root in OTP/PUF, a device key-encryption
key wrapping lower keys) is described in `FIRMWARE_REQUIREMENTS.md` section 4.
Only parts of it exist as code today; section 7 marks which.

## 2. Key slot table

`KeySlotTable` is a fixed table of `kMaxKeySlots` = 8 entries. Each entry is:

```cpp
struct KeySlot {
  u32 handle;
  u32 algorithm;
  KeySlotState state;   // kFree = 0, kActive = 1, kRetired = 2
};
```

- Handles are one-based indices (`handle = index + 1`); handle 0 is never
  valid.
- Lifecycle: `Free -> Active -> Retired -> Free`. Only a retired slot can
  return to free.
- The table has no dynamic growth and stores **no key bytes**: it is a typed
  handle allocator, not a key store.

Operations:

| Operation | Rules | Errors |
| --- | --- | --- |
| `allocate(algorithm)` | first free slot becomes `Active` with the given algorithm; returns its handle | `kOutOfRange` when all 8 slots are non-free |
| `lookup(handle)` | returns a pointer to an `Active` slot | `kInvalidArgument` (0), `kOutOfRange` (>= 8), `kInvalidState` (free or retired) |
| `retire(handle)` | `Active -> Retired`; decrements `active_count()` | errors above, plus `kInvalidState` if not active |
| `release(handle)` | `Retired -> Free` and clears the fields | errors above, plus `kInvalidState` if not retired |

Worked example (`tests/unit/test_crypto.cpp`):

```text
allocate(0x100) -> handle 1 ... allocate(0x107) -> handle 8
allocate(1)     -> kOutOfRange
lookup(1)       -> Active, algorithm 0x100
retire(1)       -> ok
lookup(1)       -> kInvalidState
retire(1)       -> kInvalidState
release(2)      -> kInvalidState (still active)
release(1)      -> ok
allocate(0x200) -> handle 1 again
```

Consumers: the NVM journal resolves its MAC key through this table on every
MAC computation and refuses to operate unless the slot is `Active`
(`docs/NVM_JOURNAL.md`).

## 3. Key vault (MMIO window)

The `pqforge_hal` register schema defines a 4 KiB key-vault window inside the
64 KiB accelerator window:

| Item | Value |
| --- | --- |
| Window offset in accelerator | `0xE000` (absolute `0x3000E000`) |
| Window size | `0x1000` |
| Data register | `0x000` (read is denied by policy; it is write-only) |
| Index register | `0x004` |
| Commit register | `0x008` |
| Status register | `0x00C` |
| Zeroize register | `0x010` |
| Status bits | Ready (bit 0), Committed (bit 1), Zeroized (bit 2) |
| Zeroize strobe | `1` |

The window must precede the reserved window (`static_assert` in
`include/pqfw/abi/pqforge_hal_regs.hpp`).

Host simulation model (`bsp/sim_host/sim_mmio.*`):

- 4 key slots of 8 words (32 bytes) each;
- writing the data register appends a word to a staging buffer and advances a
  cursor modulo 8; reading it is `kPolicyDenied` and latches a policy fault;
- writing the index register selects `value % 4`;
- writing a non-zero commit copies the staged words into the selected slot and
  marks it committed;
- writing the zeroize strobe (`1`) wipes all slots and the staging buffer,
  clears the committed flags and sets `zeroize_requested()`; the CSR control
  zeroize bit does the same.

This is a register-level model of a key vault, not a key hierarchy. It has no
key derivation, no wrapping, no access control beyond write-only data, and no
persistence.

## 4. CSP region

`linker/host_sim.ld` reserves a dedicated 16 KiB region:

| Region | Origin | Length | Contents |
| --- | --- | ---: | --- |
| CSP | `0x20040000` | 16 KiB | `.csp_ram` (`NOLOAD`) |

- `ASSERT(SIZEOF(.csp_ram) <= 16K)` fails the link if the region overflows.
- `kCspRegionBytes = 16 KiB` in `config.hpp` is the same size.
- `make_default_policy()` (`src/fault/mpu_policy.cpp`) registers the region as
  read-write with id 2, next to code (read-execute), stack (read-write),
  canary (read-only) and MMIO (read-write). `MpuPolicy::apply()` returns
  `kUnsupported` on the host because no MPU exists there.
- The canary region (`0x20044000`, 4 KiB, read-only) sits immediately above
  the stack and is asserted not to be reached by `_estack`.
- No source file in this tree currently places an object in `.csp_ram`; the
  region is a reservation with a link assertion, not a populated key store.

The rule from `FIRMWARE_REQUIREMENTS.md` FR-KEY-01: CSPs live only in the CSP
region or a heap-free secret type, never in general RAM or on the stack. The
linker region and the MPU policy exist; enforcing placement of every secret is
a code-review obligation, not something the build proves today.

## 5. Lifetime and zeroization

`include/pqfw/core/zeroize.hpp`:

- `secure_zeroize_bytes` writes `0xAA`, `0x55`, `0x00` per byte through a
  `volatile` pointer, then a compiler barrier (`asm volatile("" : : "r"(bytes)
  : "memory")`). The three-step pattern means a single stuck-at fault cannot
  leave the previous secret byte in place.
- `secure_zeroize` / `secure_zeroize_array` are typed wrappers with
  static assertions (trivially copyable, not const) and an overflow check.
- `is_zeroized` reads bytes through a `const volatile` pointer and ORs them.
- `Zeroizing<T>` (alias `SecretGuard<T>`) scrubs its value on destruction; it is
  non-copyable and non-movable.

`fips::ZeroizeController`:

- holds at most `kMaxZeroizeRegions` = 16 regions `{address, length, id}`;
- `zeroize_all()` walks them in registration order, is idempotent, and
  re-verifies each byte after the walk;
- if any region does not read back as zero the whole walk fails closed: the
  controller stays un-zeroized and reports `kZeroizeFailed`;
- test-only injection can pretend a byte failed verification.

`hal::ITamper::clear(source_mask, zeroize_done)` refuses to clear sources
until zeroization has completed; the host model `SimTamper` implements exactly
that rule. `hal::IReset` exposes `request_zeroize_reset()` for a zeroize before
reset.

Lifetime summary:

| Object | Lifetime | Cleared by |
| --- | --- | --- |
| Key slot entry | until retired/released | `release` (metadata only) |
| Key vault words (sim) | until zeroize | zeroize strobe or CSR zeroize bit |
| Any secret placed in `.csp_ram` | boot/session (policy) | `ZeroizeController`, reset/tamper policy |
| NVM journal MAC key | per key slot | key-slot lifecycle |
| OTP anti-rollback / floor | permanent | one-way burn only |

## 6. HAL contracts

`include/pqfw/hal/` defines the hardware contracts; all are pure abstract
classes with a protected non-virtual destructor (statically owned, never
deleted through a base pointer):

| Interface | Key-relevant surface |
| --- | --- |
| `IEntropy` | `get_bytes`, `health`, `min_entropy_bits_per_byte`, `zeroize` |
| `IOtp` | `read_word`, `burn_word` (0 -> 1 only), `word_count`, `is_locked` |
| `INvm` | `read`, `write`, `erase`, `sync`, `capacity_bytes` |
| `ITamper` | `status`, `enable`, `clear` (only after zeroize) |
| `IReset` | reset cause, `request_system_reset`, `request_zeroize_reset` |
| `IMmio` | bounded, alignment-checked register access |
| `IIpc` | bounded mailbox words, `kBusy` instead of blocking |
| `IClock` | monotonic ticks, checked deadlines |
| `IWatchdog` | windowed kick |

The OTP contract is one-way: a burn is an OR with the current value, and an
attempt to clear a bit is rejected rather than ignored.

## 7. Modelled vs hardware-blocked

| Item | Status in this repository |
| --- | --- |
| Key-slot handle lifecycle | Implemented and unit-tested |
| Key-vault register model (4 slots x 8 words, commit, zeroize) | Implemented in host simulation and tested |
| CSP linker region + MPU policy description | Implemented (link assertions, policy validation) |
| Zeroization primitives and controller | Implemented and unit-tested |
| OTP one-way behaviour | Simulated (`SimOtp`), tested |
| Tamper sources and clear-after-zeroize rule | Simulated (`SimTamper`), tested |
| Key wrapping / unwrapping, KEK derivation from OTP/PUF | **Not implemented in the source** (`FIRMWARE_REQUIREMENTS.md` section 4 describes the intent; how keys would be provisioned into the vault on real hardware is not specified in the source) |
| Per-key generation counters, purpose binding beyond `algorithm` | **Not implemented in the source** |
| Key material storage in `KeySlotTable` | **Not present by design**: metadata only |
| Real PUF, OTP/eFuse, tamper detectors, hardware key vault | **Hardware-blocked** (`docs/HARDWARE_EVIDENCE.md`) |
| Attestation key provisioning and its root | **Not implemented** (open decision 5 in `FIRMWARE_REQUIREMENTS.md`) |

`FIRMWARE_REQUIREMENTS.md` section 4 sketches the intended hierarchy:

```text
OTP/PUF root
  -> device key-encryption key (KEK, non-exportable)
      -> firmware verification public key (trust anchor)
      -> state-journal MAC key
      -> DRBG seed protection
      -> attestation key
      -> session/transport keys
```

That tree is design, not code: no KEK, wrapping or generation-checked key
objects exist in the source today. What exists is the typed handle table, the
register-level vault model, the CSP region and the zeroization machinery.

## 8. Security rules

- Handles are one-based, typed and bounded; a retired or free handle is never usable.
- The journal never sees key bytes: its MAC key is a typed key-slot handle.
- The key-vault data register is write-only in the register model.
- Secrets are zeroized on release, error and reset paths that are wired to the controller, with a verified read-back.
- Tamper sources cannot be cleared before zeroization completes.
- OTP bits only move 0 -> 1, so anti-rollback state cannot be rewritten downward.
- No key material is logged; the journal stores the index, auth path and a MAC, and the quote exposes the measurement digest.

## 9. Non-claims

- No hardware key vault, PUF, OTP/eFuse or tamper detector was tested; the
  host models are functional, not physical.
- No key hierarchy, key wrapping or KEK exists in code; the section 4 tree is
  a design sketch.
- The CSP region placement is enforced for the `.csp_ram` section only; nothing
  proves that every secret object is placed there.
- `MpuPolicy::apply()` is unsupported on the host, so MPU enforcement is not
  exercised.
- Zeroization is verified only for the bytes the controller is told about;
  copies elsewhere are not detected.
- No FIPS 140-3, CC, EUCC or MISRA compliance is claimed.
