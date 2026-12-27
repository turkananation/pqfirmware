#ifndef PQFW_BSP_COMMON_PQCORE_SHIM_SUPPORT_HPP
#define PQFW_BSP_COMMON_PQCORE_SHIM_SUPPORT_HPP

// Firmware side of the no_std PQCore shim: the entropy callback the shim
// binds into its DRBG, and the reporting hook for the stack measurement
// matrix.

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace bsp {

using ShimReportFn = void (*)(void* ctx, const char* line) noexcept;

// Runs the shim's per-operation measurement matrix and reports lines via
// `write(ctx, line)`. Only used by PQFW_STACK_MEASURE images.
void run_shim_measurement(ShimReportFn write, void* ctx) noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_COMMON_PQCORE_SHIM_SUPPORT_HPP
