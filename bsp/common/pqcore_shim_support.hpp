#ifndef PQFW_BSP_COMMON_PQCORE_SHIM_SUPPORT_HPP
#define PQFW_BSP_COMMON_PQCORE_SHIM_SUPPORT_HPP

// Firmware side of the no_std PQCore shim: the entropy callback the shim
// binds into its DRBG, and the reporting hook for the stack measurement
// matrix.

#include "qemu_riscv32/uart16550.hpp"

namespace pqfw {
namespace bsp {

// Runs the shim's per-operation measurement matrix and prints one line per
// operation on `uart`. Only used by the PQFW_STACK_MEASURE images.
void run_shim_measurement(Uart16550& uart) noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_COMMON_PQCORE_SHIM_SUPPORT_HPP
