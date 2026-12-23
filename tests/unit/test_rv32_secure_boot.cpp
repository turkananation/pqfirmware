// Verifies the embedded RV32 signed-boot test vectors.
//
// bsp/qemu_riscv32/signed_test_image.hpp holds the ML-DSA-65 vector (kept for
// larger platforms) and bsp/qemu_riscv32/signed_test_image_lms.hpp holds the LMS
// and HSS vectors that the qemu RV32 image verifies at boot with the no_std
// PQCore shim. On the host we re-verify the exact same bytes with the real
// PQCore C ABI, so a corrupted or stale vector fails here as well as (or
// instead of) on qemu. The null-engine path is exercised in every build and
// must always fail closed.

#include <array>

#include "pqcore_host_engine.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/signed_image.hpp"
#include "qemu_riscv32/signed_test_image.hpp"
#include "qemu_riscv32/signed_test_image_lms.hpp"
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

ConstByteSpan lms_image_span() {
  return ConstByteSpan(pqfw::bsp::kRv32LmsSignedImage.data(),
                       pqfw::bsp::kRv32LmsSignedImage.size());
}

ConstByteSpan lms_public_key_span() {
  return ConstByteSpan(pqfw::bsp::kRv32LmsTestPublicKey.data(),
                       pqfw::bsp::kRv32LmsTestPublicKey.size());
}

ConstByteSpan hss_image_span() {
  return ConstByteSpan(pqfw::bsp::kRv32HssSignedImage.data(),
                       pqfw::bsp::kRv32HssSignedImage.size());
}

ConstByteSpan hss_public_key_span() {
  return ConstByteSpan(pqfw::bsp::kRv32HssTestPublicKey.data(),
                       pqfw::bsp::kRv32HssTestPublicKey.size());
}

}  // namespace

void test_rv32_signed_image_vector() {
  // An all-null engine table is refused before any hash or signature work.
  pqfw::abi::PqcoreEngineApi empty{};
  PQFW_CHECK(pqfw::boot::verify_signed_image(empty, 0U, image_span(),
                                             public_key_span(),
                                             pqfw::bsp::kRv32SignedImageSku)
                 .error() == pqfw::Error::kNotInitialized);
  PQFW_CHECK(pqfw::boot::verify_signed_image(empty, 0U, lms_image_span(),
                                             lms_public_key_span(),
                                             pqfw::bsp::kRv32LmsSignedImageSku)
                 .error() == pqfw::Error::kNotInitialized);
  PQFW_CHECK(pqfw::boot::verify_signed_image(empty, 0U, hss_image_span(),
                                             hss_public_key_span(),
                                             pqfw::bsp::kRv32HssSignedImageSku)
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
  PQFW_CHECK(pqfw::boot::verify_signed_image(hash_only, 0U, lms_image_span(),
                                             lms_public_key_span(),
                                             pqfw::bsp::kRv32LmsSignedImageSku)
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

  // LMS vector: the RV32 secure-boot signature.
  const pqfw::Result<pqfw::boot::VerifiedImage> lms_verified =
      pqfw::boot::verify_signed_image(*api, module, lms_image_span(),
                                      lms_public_key_span(),
                                      pqfw::bsp::kRv32LmsSignedImageSku);
  PQFW_CHECK(lms_verified.is_ok());
  if (lms_verified.is_ok()) {
    PQFW_CHECK(lms_verified.value().svn == pqfw::bsp::kRv32LmsSignedImageSvn);
    PQFW_CHECK(lms_verified.value().algorithm ==
               pqfw::boot::SignatureAlgorithm::kLms);
  }

  // HSS vector: the multi-level path.
  const pqfw::Result<pqfw::boot::VerifiedImage> hss_verified =
      pqfw::boot::verify_signed_image(*api, module, hss_image_span(),
                                      hss_public_key_span(),
                                      pqfw::bsp::kRv32HssSignedImageSku);
  PQFW_CHECK(hss_verified.is_ok());
  if (hss_verified.is_ok()) {
    PQFW_CHECK(hss_verified.value().algorithm ==
               pqfw::boot::SignatureAlgorithm::kHss);
  }

  // Wrong SKU is a policy rejection, not a crypto failure.
  PQFW_CHECK(pqfw::boot::verify_signed_image(*api, module, image_span(),
                                             public_key_span(), 0x2U)
                 .error() == pqfw::Error::kPolicyDenied);
  PQFW_CHECK(pqfw::boot::verify_signed_image(*api, module, lms_image_span(),
                                             lms_public_key_span(), 0x2U)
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

  std::array<u8, pqfw::bsp::kRv32LmsSignedImage.size()> lms_tampered =
      pqfw::bsp::kRv32LmsSignedImage;
  lms_tampered[pqfw::kImageHeaderBytes] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_signed_image(
                 *api, module,
                 ConstByteSpan(lms_tampered.data(), lms_tampered.size()),
                 lms_public_key_span(), pqfw::bsp::kRv32LmsSignedImageSku)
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

  // A flipped byte in the detached LMS signature is an authentication failure.
  std::array<u8, pqfw::bsp::kRv32LmsSignedImage.size()> lms_bad_signature =
      pqfw::bsp::kRv32LmsSignedImage;
  lms_bad_signature[pqfw::kImageHeaderBytes + 64U + 8U] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_signed_image(
                 *api, module,
                 ConstByteSpan(lms_bad_signature.data(),
                               lms_bad_signature.size()),
                 lms_public_key_span(), pqfw::bsp::kRv32LmsSignedImageSku)
                 .error() == pqfw::Error::kAuthenticationFailed);

  // A descriptor that claims a different algorithm than the header is
  // rejected before any crypto runs.
  std::array<u8, pqfw::bsp::kRv32LmsSignedImage.size()> wrong_algo =
      pqfw::bsp::kRv32LmsSignedImage;
  wrong_algo[0x40U] = 1U;  // descriptor algorithm -> ML-DSA-65
  PQFW_CHECK(pqfw::boot::verify_signed_image(
                 *api, module,
                 ConstByteSpan(wrong_algo.data(), wrong_algo.size()),
                 lms_public_key_span(), pqfw::bsp::kRv32LmsSignedImageSku)
                 .error() == pqfw::Error::kInvalidArgument);
#endif
}
