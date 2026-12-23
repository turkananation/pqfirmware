// Verifies the embedded RV32 signed-boot test vector.
//
// The vector in bsp/qemu_riscv32/signed_test_image.hpp is what the qemu RV32
// image verifies at boot with the no_std PQCore shim. On the host we re-verify
// the exact same bytes with the real PQCore C ABI, so a corrupted or stale
// vector fails here as well as (or instead of) on qemu. The null-engine path is
// exercised in every build and must always fail closed.

#include <array>

#include "pqcore_host_engine.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/signed_image.hpp"
#include "qemu_riscv32/signed_test_image.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ConstByteSpan;
using pqfw::u32;
using pqfw::u8;

ConstByteSpan image_span() {
  return ConstByteSpan(pqfw::bsp::kRv32SignedImage.data(),
                       pqfw::bsp::kRv32SignedImage.size());
}

ConstByteSpan public_key_span() {
  return ConstByteSpan(pqfw::bsp::kRv32TestPublicKey.data(),
                       pqfw::bsp::kRv32TestPublicKey.size());
}

}  // namespace

void test_rv32_signed_image_vector() {
  // An all-null engine table is refused before any hash or signature work.
  pqfw::abi::PqcoreEngineApi empty{};
  PQFW_CHECK(pqfw::boot::verify_signed_image(empty, 0U, image_span(),
                                             public_key_span(),
                                             pqfw::bsp::kRv32SignedImageSku)
                 .error() == pqfw::Error::kNotInitialized);

  // A table with the hash bound but no signature verifier also fails closed.
  pqfw::abi::PqcoreEngineApi hash_only{};
  hash_only.module_sha3_256 = [](pqfw::abi::PqcoreModule, const u8* in,
                                u32 len, u8* out,
                                pqfw::abi::PqcoreServiceOutput*) noexcept
      -> pqfw::abi::PqcoreError {
    static_cast<void>(in);
    static_cast<void>(len);
    static_cast<void>(out);
    return pqfw::abi::PqcoreError{pqfw::abi::kPqcoreOk, 0U};
  };
  PQFW_CHECK(pqfw::boot::verify_signed_image(hash_only, 0U, image_span(),
                                             public_key_span(),
                                             pqfw::bsp::kRv32SignedImageSku)
                 .error() == pqfw::Error::kIntegrityFailed);

#if defined(PQFW_HAVE_PQCORE)
  PQFW_CHECK(pqfw::test::host_engine_init().is_ok());
  const pqfw::abi::PqcoreEngineApi* api = pqfw::test::host_engine_api();
  PQFW_CHECK(api != nullptr);
  if (api == nullptr) {
    return;
  }
  const pqfw::abi::PqcoreModule module = pqfw::test::host_engine_module();

  const pqfw::Result<pqfw::boot::VerifiedImage> verified =
      pqfw::boot::verify_signed_image(*api, module, image_span(),
                                      public_key_span(),
                                      pqfw::bsp::kRv32SignedImageSku);
  PQFW_CHECK(verified.is_ok());
  if (verified.is_ok()) {
    PQFW_CHECK(verified.value().svn == pqfw::bsp::kRv32SignedImageSvn);
    PQFW_CHECK(verified.value().algorithm ==
               pqfw::boot::SignatureAlgorithm::kMlDsa65);
  }

  // Wrong SKU is a policy rejection, not a crypto failure.
  PQFW_CHECK(pqfw::boot::verify_signed_image(*api, module, image_span(),
                                             public_key_span(), 0x2U)
                 .error() == pqfw::Error::kPolicyDenied);

  // One flipped payload byte is rejected by the SHA3-256 comparison.
  std::array<u8, pqfw::bsp::kRv32SignedImage.size()> tampered =
      pqfw::bsp::kRv32SignedImage;
  tampered[pqfw::kImageHeaderBytes] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_signed_image(
                 *api, module,
                 ConstByteSpan(tampered.data(), tampered.size()),
                 public_key_span(), pqfw::bsp::kRv32SignedImageSku)
                 .error() == pqfw::Error::kIntegrityFailed);

  // One flipped c_tilde byte (start of the signature) is rejected by ML-DSA-65
  // verify with an authentication failure, not a decoding error.
  std::array<u8, pqfw::bsp::kRv32SignedImage.size()> bad_signature =
      pqfw::bsp::kRv32SignedImage;
  bad_signature[pqfw::kImageHeaderBytes + 64U] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_signed_image(
                 *api, module,
                 ConstByteSpan(bad_signature.data(), bad_signature.size()),
                 public_key_span(), pqfw::bsp::kRv32SignedImageSku)
                 .error() == pqfw::Error::kAuthenticationFailed);
#endif
}
