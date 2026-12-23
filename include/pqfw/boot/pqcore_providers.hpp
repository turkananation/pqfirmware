#ifndef PQFW_BOOT_PQCORE_PROVIDERS_HPP
#define PQFW_BOOT_PQCORE_PROVIDERS_HPP

// pqcore-backed implementations of the boot hash and signature contracts.
//
// The engine is injected as a function table plus an opaque module handle, so
// the freestanding image carries no link-time dependency on pqcore: a null or
// incomplete table fails closed with kNotInitialized.
//
// Hash: SHA3-256 through pqcore_module_sha3_256, as the image format requires.
// The generic crypto service keeps SHA-256 separately for callers that need it.
//
// Signatures: ML-DSA-65, ML-DSA-87, LMS and HSS. LMS/HSS have no context
// parameter, so the verifier stages the header prefix followed by the payload
// into a bounded buffer and signs/verifies that concatenation.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/image_verifier.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"

namespace pqfw {
namespace boot {

class PqcoreHashProvider final : public IHashProvider {
 public:
  constexpr PqcoreHashProvider() noexcept : api_(nullptr), module_(0U) {}
  constexpr PqcoreHashProvider(const abi::PqcoreEngineApi& api,
                               abi::PqcoreModule module) noexcept
      : api_(&api), module_(module) {}

  // Binds after static (constant) initialization.
  void rebind(const abi::PqcoreEngineApi& api,
              abi::PqcoreModule module) noexcept {
    api_ = &api;
    module_ = module;
  }

  [[nodiscard]] Result<void> hash32(ConstByteSpan data,
                                   ByteSpan digest_out) noexcept override;

 private:
  const abi::PqcoreEngineApi* api_;
  abi::PqcoreModule module_;
};

class PqcoreSignatureVerifier final : public ISignatureVerifier {
 public:
  // `public_key` is the root key anchor, borrowed for the verifier lifetime.
  PqcoreSignatureVerifier(const abi::PqcoreEngineApi& api,
                          abi::PqcoreModule module,
                          ConstByteSpan public_key) noexcept
      : api_(&api), module_(module), public_key_(public_key),
        last_indicator_(1U) {}

  [[nodiscard]] Result<void> verify(SignatureAlgorithm algorithm,
                                   ConstByteSpan header_prefix,
                                   ConstByteSpan payload,
                                   ConstByteSpan signature) noexcept override;

  // pqcore's one-byte indicator from the last verify: 0 approved,
  // 1 non-approved. Defaults to 1 (non-approved) before any call.
  [[nodiscard]] u8 last_indicator() const noexcept { return last_indicator_; }

 private:
  [[nodiscard]] Result<void> verify_lms(bool hss, ConstByteSpan header_prefix,
                                       ConstByteSpan payload,
                                       ConstByteSpan signature) noexcept;

  const abi::PqcoreEngineApi* api_;
  abi::PqcoreModule module_;
  ConstByteSpan public_key_;
  u8 last_indicator_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_PQCORE_PROVIDERS_HPP
