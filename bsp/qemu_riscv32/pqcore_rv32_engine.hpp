#ifndef PQFW_BSP_QEMU_RISCV32_PQCORE_RV32_ENGINE_HPP
#define PQFW_BSP_QEMU_RISCV32_PQCORE_RV32_ENGINE_HPP

// RV32 engine table bound to the no_std PQCore shim.
//
// The full PQCore C ABI needs the std platform, so the RV32 image links
// rust/pqcore_rv32_shim instead: a no_std static library exposing SHA3-256,
// ML-DSA-65 verify and LMS/HSS verify. The table binds SHA3-256 and LMS/HSS;
// every other entry stays null and the providers fail closed on it. The RV32
// secure-boot signature is LMS: its verification stays far below the 64 KiB
// stack budget, while ML-DSA-65 verify (about 116 KiB) does not fit and is
// therefore not bound here (the shim still exports it for larger platforms).
//
// When PQFW_HAVE_PQCORE_RV32 is not defined (the shim is not linked) the table
// is all-null, which is the same fail-closed contract as the other
// freestanding images.

#include "pqfw/abi/pqcore_ffi.hpp"

namespace pqfw {
namespace bsp {

// True when the image was built with the PQCore RV32 shim linked in.
[[nodiscard]] bool rv32_engine_available() noexcept;

// The partial engine table: SHA3-256 and LMS/HSS verify when available,
// otherwise every member is null. ML-DSA-65 verify is never bound on RV32.
[[nodiscard]] const abi::PqcoreEngineApi& rv32_engine_api() noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_RISCV32_PQCORE_RV32_ENGINE_HPP
