# pqfirmware layered architecture (P2 foundation)

Status: host simulation only. No hardware has been tested, no firmware product
exists, and no MISRA, FIPS, CC or EUCC compliance is claimed.

This document describes the layered foundation added under `include/pqfw/`,
`src/`, `bsp/`, `linker/`, `scripts/` and `tests/`. The existing host-sim
files under `include/pqfirmware/` and `src/*.cpp` are a separate, concurrently
developed tree and are not modified by this work.

## 1. Layers and dependency direction

Dependencies point downward only. `scripts/check_layer_deps.py` enforces the
matrix below on every quoted include.

| Layer | May include | Deliberately cannot see |
| --- | --- | --- |
| `core/` | nothing outside core (plus `config.hpp`) | hal, abi, crypto, protocol, bsp |
| `hal/` | core | crypto, protocol, app, bsp |
| `abi/` | core (+ vendored generated pqforge_hal header) | crypto, fips, protocol, bsp |
| `crypto/` | core, hal, abi | protocol, boot, app, bsp |
| `fips/` | core, hal, crypto | protocol, boot, app, bsp |
| `protocol/` | core, hal, abi, fips | boot, app, bsp |
| `boot/` | core, hal, abi, crypto, fault | protocol, app, bsp |
| `fault/` | core, hal | crypto, protocol, bsp |
| `app/` | every layer except bsp | `bsp/<target>/` includes |
| `bsp/<target>/` | core, hal, abi, bsp/common | crypto, protocol, fips, app |

Two consequences are intentional:

- `fault/` declares `IFaultResponder` instead of calling the FIPS zeroize
  controller, because it may not include `fips/`.
- `protocol/` dispatches through a handler table of plain function pointers
  instead of including `crypto/`; `app/` binds the crypto service.

## 2. Interface style

Hardware contracts in `hal/` are pure abstract classes with a protected,
non-virtual destructor: they are statically owned and never destroyed through
a base pointer. The architecture sketch prefers compile-time static
polymorphism; the scaffold keeps the same no-delete-through-base rule but uses
virtual dispatch for testability. That choice is recorded as an open item in
this document, not as a compliance argument.

Leaf driver classes are `final`, so `-Wnon-virtual-dtor` can prove that no
object is deleted through a base with a non-virtual destructor.

## 3. BSP

- `bsp/common/reg_accessor.hpp` - `Reg32<Address>` / `Reg8<Address>`, the
  single place where an integer becomes a `volatile` register pointer
  (deviation DEV-MMIO-001).
- `bsp/common/linker_symbols.hpp` - the symbols exported by the linker
  script.
- `bsp/sim_host/` - functional host models: the 64 KiB MMIO register window,
  clock, raw entropy driver, one-way OTP, NVM, IPC FIFOs, windowed watchdog,
  reset and tamper. They model policy, not timing or silicon. The MMIO model
  enforces the schema access policies: W1C tamper, magic-strobed zeroize,
  windowed watchdog kick, production-refused fault injection, and
  generation-tracked ring doorbells.

The MMIO contract is not re-typed: `include/pqfw/abi/pqforge_hal_regs.hpp`
aliases the vendored generated `pqforge_hal_regs.hpp`, so every offset, size
and bit position comes from `pqforge_hal/register_schema.toml`.

## 4. Build entry points

This tree is built by its own targets so the shared root build files are
never touched:

```sh
make -f Makefile.pqfw test          # host unit + fault-injection tests
make -f Makefile.pqfw test-sanitize # ASan + UBSan
make -f Makefile.pqfw firmware      # freestanding ELF, linker/host_sim.ld
make -f Makefile.pqfw check         # all scripts
cmake -S cmake/pqfw -B build-pqfw-cmake -G Ninja
cmake --build build-pqfw-cmake
ctest --test-dir build-pqfw-cmake --output-on-failure
```

## 5. Open items

- The architecture sketch shows 40 KiB for the stack; the owner-locked
  roadmap decision is 64 KiB and this tree implements 64 KiB.
- The sketch's MMIO diagram predates the regenerated schema; the generated
  header is authoritative here. The sketch places tamper/zeroize/watchdog at
  `0x3000_3000`; ABI 1 places them in reserved words inside the CSR and
  mailbox windows so no existing offset moves (see `MEMORY_MAP.md`).
- The documented FIPS 32-bit state constants have a measured minimum Hamming
  distance of 12. The architecture target of 16 is met by the stored
  dual-rail word (state plus inverted state), whose measured minimum is 24;
  see `FIPS_BOUNDARY.md` for the decision.
- Entropy policy belongs to `pqcore-entropy`; firmware implements only the
  bus driver behind `hal::IEntropy`.
- The image hash is SHA3-256 through `pqcore_module_sha3_256`; SHA-256 remains
  a separate generic service for callers that need it. LMS and HSS image
  signatures are verified through `pqcore_lms_verify` / `pqcore_hss_verify`
  (the header prefix is staged in front of the payload because LMS has no
  context parameter), and `pqcore_hss_public_key_levels` validates a root key
  before use.
- pqcore's registry currently marks no service approved, so its one-byte
  service indicator reads 1 (non-approved) even for standard algorithms. The
  firmware records that value; it does not override it.
