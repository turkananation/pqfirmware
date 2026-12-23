#include "qemu_riscv32/lms_test_signer.hpp"

#include <array>

#include "pqfw/config.hpp"

#if defined(PQFW_HAVE_PQCORE_RV32)

// Test-only LMS signing exports of rust/pqcore_rv32_shim.
extern "C" {
int pqfw_rv32_lms_test_public_key(const pqfw::u8* id, const pqfw::u8* seed,
                                 pqfw::u8* out, pqfw::u32 out_len) noexcept;
int pqfw_rv32_lms_test_sign(const pqfw::u8* id, const pqfw::u8* seed,
                           pqfw::u32 q, const pqfw::u8* randomizer,
                           const pqfw::u8* message, pqfw::u32 message_len,
                           pqfw::u8* out, pqfw::u32 out_len) noexcept;
}

namespace pqfw {
namespace bsp {

namespace {

// PUBLIC TEST DATA - not a secret, not a production key.
constexpr std::array<u8, 16U> kTestId = {
    0x50U, 0x51U, 0x46U, 0x57U, 0x2DU, 0x51U, 0x54U, 0x2DU,
    0x4CU, 0x4DU, 0x53U, 0x2DU, 0x30U, 0x31U, 0x00U, 0x00U};
constexpr std::array<u8, 32U> kTestSeed = {
    0x51U, 0x75U, 0x6FU, 0x74U, 0x65U, 0x2DU, 0x54U, 0x65U,
    0x73U, 0x74U, 0x2DU, 0x4CU, 0x4DU, 0x53U, 0x2DU, 0x53U,
    0x65U, 0x65U, 0x64U, 0x2DU, 0x30U, 0x31U, 0x00U, 0x00U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U};
constexpr std::array<u8, 32U> kTestRandomizer = {
    0x52U, 0x61U, 0x6DU, 0x64U, 0x6FU, 0x6DU, 0x69U, 0x7AU,
    0x65U, 0x72U, 0x2DU, 0x54U, 0x65U, 0x73U, 0x74U, 0x2DU,
    0x30U, 0x31U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U};

}  // namespace

Result<void> lms_test_public_key(ByteSpan out) noexcept {
  if (out.size() != kLmsTestPublicKeyBytes) {
    return Error::kInvalidLength;
  }
  const int result = pqfw_rv32_lms_test_public_key(
      kTestId.data(), kTestSeed.data(), out.data(),
      static_cast<u32>(out.size()));
  return result == 0 ? Result<void>{} : Result<void>{Error::kInternal};
}

Result<u32> lms_test_sign(ConstByteSpan message,
                          ByteSpan signature_out) noexcept {
  if (signature_out.size() != kLmsTestSignatureBytes) {
    return Error::kInvalidLength;
  }
  const int result = pqfw_rv32_lms_test_sign(
      kTestId.data(), kTestSeed.data(), kLmsTestLeaf, kTestRandomizer.data(),
      message.data(), static_cast<u32>(message.size()), signature_out.data(),
      static_cast<u32>(signature_out.size()));
  if (result != 0) {
    return Error::kInternal;
  }
  return static_cast<u32>(kLmsTestSignatureBytes);
}

}  // namespace bsp
}  // namespace pqfw

#else  // !PQFW_HAVE_PQCORE_RV32

namespace pqfw {
namespace bsp {

Result<void> lms_test_public_key(ByteSpan /*out*/) noexcept {
  return Error::kNotInitialized;
}

Result<u32> lms_test_sign(ConstByteSpan /*message*/,
                          ByteSpan /*signature_out*/) noexcept {
  return Error::kNotInitialized;
}

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_HAVE_PQCORE_RV32
