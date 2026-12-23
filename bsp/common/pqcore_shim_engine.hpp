#ifndef PQFW_BSP_COMMON_PQCORE_SHIM_ENGINE_HPP
#define PQFW_BSP_COMMON_PQCORE_SHIM_ENGINE_HPP

// Engine table bound to the no_std PQCore shim (rust/pqcore_rv32_shim, built
// for both RV32IMAC and RV64GC).
//
// The full PQCore C ABI needs the std platform, so the freestanding images
// link the shim instead: a no_std static library exporting the ABI subset
// mirrored in pqcore_ffi.hpp plus the experimental FN-DSA/HQC entry points
// that have no C ABI. This table binds every member the ABI mirror declares.
//
// Every shim entry reports a non-approved service indicator: it performs no
// module lifecycle, self-tests or validation. The C++ providers keep the
// fail-closed contract for a null table or null member.
//
// When PQFW_HAVE_PQCORE_SHIM is not defined (the shim is not linked) the table
// is all-null.

#include "pqfw/abi/pqcore_ffi.hpp"

namespace pqfw {
namespace bsp {

// True when the image was built with the PQCore shim linked in.
[[nodiscard]] bool shim_engine_available() noexcept;

// The engine table: every member bound when available, otherwise all null.
[[nodiscard]] const abi::PqcoreEngineApi& shim_engine_api() noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_COMMON_PQCORE_SHIM_ENGINE_HPP
