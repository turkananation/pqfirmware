#ifndef PQFW_BSP_QEMU_RISCV32_LMS_TEST_SIGNER_HPP
#define PQFW_BSP_QEMU_RISCV32_LMS_TEST_SIGNER_HPP

// Test-only LMS key material for the qemu RV32 attestation bring-up.
//
// qemu has no OTP, no PUF and no durable state, so a real per-device
// attestation key cannot exist here. This module derives an LMS key from a
// fixed seed that is PUBLIC TEST DATA: the same values are in the source tree
// and confer no security. Signing uses one fixed leaf per boot, and the signed
// quote is verified on target immediately (sign-then-verify), so the bring-up
// exercises the real LMS code without claiming a production key.
//
// Production must provision a per-device key and durable leaf state through
// the stateful-signature journal (item 3) before this path is trusted.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace bsp {

// Parameter set: SHA-256, LM-OTS w=8, LMS h=5 (see the RV32 shim).
inline constexpr usize kLmsTestPublicKeyBytes = 56U;
inline constexpr usize kLmsTestSignatureBytes = 1292U;
// The leaf signed once per boot. Fixed because no durable state exists here.
inline constexpr u32 kLmsTestLeaf = 1U;

// Computes the public key matching the test seed.
[[nodiscard]] Result<void> lms_test_public_key(ByteSpan out) noexcept;

// Signs `message` at kLmsTestLeaf with the test seed.
[[nodiscard]] Result<u32> lms_test_sign(ConstByteSpan message,
                                        ByteSpan signature_out) noexcept;

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_RISCV32_LMS_TEST_SIGNER_HPP
