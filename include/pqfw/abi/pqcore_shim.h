#ifndef PQFW_ABI_PQCORE_SHIM_HPP
#define PQFW_ABI_PQCORE_SHIM_HPP

#include <cstdint>

// Freestanding PQCore shim symbols linked into the qemu RISC-V images.
//
// The authoritative PQCore C ABI (pqcore/include/pqcore.h, 97 symbols) is
// exported by the shim under the same `pqcore_*` names and bound through
// `include/pqfw/abi/pqcore_ffi.hpp` / `bsp/common/pqcore_shim_engine.cpp`.
//
// This header declares only the shim-specific symbols that are NOT part of
// the authoritative PQCore C ABI:
//   - pqfw_entropy_fill: firmware-provided entropy callback used by the shim
//     DRBG when seeded via `pqcore_module_set_entropy_callback` /
//     measurement harness support.
//   - pqfw_shim_sha{384,512,3_384,3_512}: hash extensions with no
//     authoritative pqcore C ABI name (declared in pqcore_ffi.hpp).
//   - pqfw_shim_measure_all / pqfw_shim_measure_report_fn: measurement-image
//     harness entry point.

extern "C" {

// Firmware entropy callback (implemented by the BSP / host fixture).
int pqfw_entropy_fill(uint8_t* out, uint32_t len);

// Per-operation stack measurement harness (PQFW_STACK_MEASURE images only).
using pqfw_shim_measure_report_fn =
    void (*)(const uint8_t* name, uint32_t name_len, uint32_t stack_bytes, int32_t status);
void pqfw_shim_measure_all(pqfw_shim_measure_report_fn report);

}  // extern "C"

#endif  // PQFW_ABI_PQCORE_SHIM_HPP
