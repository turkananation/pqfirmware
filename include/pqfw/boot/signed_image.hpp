#ifndef PQFW_BOOT_SIGNED_IMAGE_HPP
#define PQFW_BOOT_SIGNED_IMAGE_HPP

// One-call signed-image verification for a boot stage.
//
// Binds the injected PQCore engine to the boot hash/signature providers and
// runs the complete ImageVerifier policy. A null or incomplete engine table
// fails closed through the providers (kNotInitialized); nothing is returned as
// verified without a payload hash match and a signature check.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/image_verifier.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"

namespace pqfw {
namespace boot {

[[nodiscard]] Result<VerifiedImage> verify_signed_image(
    const abi::PqcoreEngineApi& api, abi::PqcoreModule module,
    ConstByteSpan image, ConstByteSpan public_key,
    u32 expected_sku_mask) noexcept;

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_SIGNED_IMAGE_HPP
