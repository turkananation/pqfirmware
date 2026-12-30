# ADR 0003: Inject the PQCore engine as a function table

- Status: accepted (implemented)
- Date: not recorded in the source
- Owners: repository owner

## Context

The cryptographic boundary is `pqcore-module`, not this firmware
(`docs/FIPS_BOUNDARY.md`; `docs/ROADMAP.md` decision 3). Firmware therefore has
to reach PQCore's C ABI, but three constraints make a direct link unsuitable
for every target:

- The freestanding firmware image must carry no link-time dependency on
  PQCore (`include/pqfw/boot/pqcore_providers.hpp`; `docs/BOOT_AND_SIMULATION.md`
  section 3).
- The full `pqcore-ffi` depends on the std platform and does not compile for
  `riscv32imac-unknown-none-elf` (`docs/POST_BOOT_IMPLEMENTATION.md` item 1).
- Host tests want the real engine, while an image without one must still boot
  and refuse safely.

## Decision

Represent the engine as `abi::PqcoreEngineApi`, a table of function pointers,
plus an opaque `abi::PqcoreModule` handle (`include/pqfw/abi/pqcore_ffi.hpp`).
Each consumer checks the entries it needs and returns `Error::kNotInitialized`
when a table or member is null. The BSP owns the table; the app layer owns the
policy that uses it (`src/app/main_loop.cpp`, `pqfw_app_verify_image`).

Current bindings:

| Build | Engine table |
| --- | --- |
| Host tests | `pqcore_host_engine`; `test-pqcore` links the real `libpqcore_ffi.a` |
| Host freestanding ELF | null table; every crypto path fails closed |
| qemu RV32 | full 97-entry `PqcoreEngineApi` table bound to `rust/pqcore_rv32_shim`, including ML-DSA-87, ML-KEM, SLH-DSA, LMS/HSS and the experimental/non-approved FN-DSA and HQC entries; four hash helpers (`pqfw_shim_sha384`, `pqfw_shim_sha512`, `pqfw_shim_sha3_384`, `pqfw_shim_sha3_512`) are shim-only exports with no table slot |
| qemu RV64 | the same shim engine table (`bsp/qemu_riscv64/boot.cpp` calls `shim_engine_api()`), 119 measured operations |
| qemu ARM MPS2, AArch64 virt | the same shim engine table (`bsp/qemu_arm_mps2/boot.cpp`, `bsp/qemu_aarch64_virt/boot.cpp` call `shim_engine_api()`), 117 measured operations each |
| qemu s390x virt | the same shim engine table where the shim target is linked (`bsp/qemu_s390x_virt/boot.cpp` calls `shim_engine_api()`) |

## Consequences

- A missing entry point is a typed error, never a fabricated result. The
  providers return `kNotInitialized`; the RV32 shim has no lifecycle or
  self-tests, so its service indicator is always non-approved and the firmware
  records it rather than overriding it (`docs/BOOT_AND_SIMULATION.md` section 3).
- Adding a service means adding a table member and binding it in each BSP that
  claims it; partial tables are expected and must fail closed.
- The service indicator polarity is handled in one place
  (`fips::ServiceIndicator::from_pqcore_indicator`).
- The engine table is a plain aggregate, so it can live in static storage and
  needs no dynamic initialization.

## Alternatives

- **Link PQCore directly into every image.** Not possible for the freestanding
  and RV32 images for the reasons above; the host tests already do the
  equivalent through `test-pqcore`.
- **Use the full `pqcore-ffi` on RV32.** Documented as failing: missing
  `#[panic_handler]` and hundreds of `std` errors
  (`docs/POST_BOOT_IMPLEMENTATION.md` item 1). The no_std shim was written
  instead.
- **Boot without PQCore.** Done for the host freestanding image: it passes an
  all-null table and fails closed.

## Sources

`include/pqfw/abi/pqcore_ffi.hpp`; `include/pqfw/boot/pqcore_providers.hpp`;
`include/pqfw/boot/signed_image.hpp`; `src/boot/pqcore_providers.cpp`;
`src/app/main_loop.cpp`; `docs/BOOT_AND_SIMULATION.md` section 3;
`docs/POST_BOOT_IMPLEMENTATION.md` items 1 and 4; `docs/FIPS_BOUNDARY.md`;
`rust/pqcore_rv32_shim/src/lib.rs`.
