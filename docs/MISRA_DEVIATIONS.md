# MISRA deviations (recorded, not approved)

Status: **no MISRA C++:2023 compliance claim.** These deviations are recorded
for review. None has been approved under MISRA Compliance:2020, and no
qualified commercial MISRA checker has been run. `docs/misra.md` and
`docs/MISRA_BASELINE.md` hold the baseline record.

| ID | Location | Rule area | Justification | Status |
| --- | --- | --- | --- | --- |
| DEV-MMIO-001 | `bsp/common/reg_accessor.hpp` | Pointer conversions / integer-to-pointer | Hardware registers are at fixed physical addresses. The conversion is confined to `Reg32<Address>::pointer()` (32-bit registers) and `Reg8<Address>::pointer()` (byte-wide registers, e.g. the 16550 UART), and every access is volatile and aligned. | Recorded, unapproved |
| DEV-ZERO-001 | `include/pqfw/core/zeroize.hpp` | Pointer conversions | Zeroization must write through `volatile` byte pointers and defeat dead-store elimination. Confined to this header with a compiler memory clobber. | Recorded, unapproved |
| DEV-ASM-001 | `bsp/sim_host/startup.cpp` | Inline assembly | The freestanding host-sim image needs a raw `_start` and a host exit syscall; there is no libc. Two instructions, guarded per architecture. | Recorded, unapproved |
| DEV-TRAP-001 | `include/pqfw/core/types.hpp` | Error handling | `trap()` uses `__builtin_trap()` for violated invariants on a security path where returning is worse than halting. Only reachable after a broken invariant. | Recorded, unapproved |
| DEV-VIRT-001 | `include/pqfw/hal/` | Dynamic polymorphism | The architecture sketch prefers static polymorphism. The scaffold uses pure abstract interfaces with protected non-virtual destructors for testability; no object is deleted through a base pointer. | Recorded, open design item |
| DEV-MACRO-001 | `include/pqfw/config.hpp` | Preprocessor | A single object-like `PQFW_TARGET` build define selects the BSP at link time, as the architecture permits for `bsp/` translation units. No function-like macro is used in firmware code. | Recorded, unapproved |

Host tests use additional host-only constructs (function-like `PQFW_CHECK`,
`<cstdio>`, test-only fault-injection hooks compiled under
`PQFW_FAULT_INJECTION`). Tests are not firmware and are outside the firmware
compliance argument.
