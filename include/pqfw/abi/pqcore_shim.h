#ifndef PQFW_ABI_PQCORE_SHIM_H
#define PQFW_ABI_PQCORE_SHIM_H

// C contract of the no_std PQCore shim (rust/pqcore_rv32_shim), built for both
// the RV32IMAC and RV64GC images.
//
// The shim exports the PQCore C ABI subset mirrored in pqcore_ffi.hpp plus the
// experimental FN-DSA/HQC entry points (pqfw_shim_*), which have no PQCore C
// ABI. This header declares only what the firmware itself must provide or
// call; the algorithm entry points come from pqcore_ffi.hpp.

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Entropy contract.
//
// The C++ firmware owns the entropy source and must provide this symbol to
// the shim. It fills out[..len] completely, returns 0 on success and non-zero
// on failure. The shim binds it into HMAC_DRBG (SP 800-90A, SHA-256)
// instantiation together with a 16-byte nonce; on qemu the firmware forwards
// its existing test entropy path (there is no TRNG in qemu). The shim
// zeroizes every buffer that holds seed material, on success and failure.
int pqfw_entropy_fill(uint8_t* out, uint32_t len);

// Per-operation stack measurement report.
//
// name is not NUL-terminated; stack_bytes is the operation's measured stack
// high-water; status is 0 for the expected outcome, a negative PQCore status
// on failure, and 1 when a negative check unexpectedly succeeded.
typedef void (*pqfw_shim_report_fn)(const uint8_t* name, uint32_t name_len,
                                    uint32_t stack_bytes, int32_t status);

// Runs the whole per-operation measurement matrix. Only called from the
// PQFW_STACK_MEASURE instrumentation images, whose stack is enlarged for
// measurement; it never changes the declared platform budget of a product image.
void pqfw_shim_measure_all(pqfw_shim_report_fn report);

#ifdef __cplusplus
}
#endif

#endif  // PQFW_ABI_PQCORE_SHIM_H
