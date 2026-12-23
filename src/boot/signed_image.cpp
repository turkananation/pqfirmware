#include "pqfw/boot/signed_image.hpp"

#include "pqfw/boot/pqcore_providers.hpp"

namespace pqfw {
namespace boot {

Result<VerifiedImage> verify_signed_image(const abi::PqcoreEngineApi& api,
                                          abi::PqcoreModule module,
                                          ConstByteSpan image,
                                          ConstByteSpan public_key,
                                          u32 expected_sku_mask) noexcept {
  PqcoreHashProvider hash(api, module);
  PqcoreSignatureVerifier signature(api, module, public_key);
  ImageVerifier verifier(hash, signature);
  return verifier.verify(image, expected_sku_mask);
}

}  // namespace boot
}  // namespace pqfw
