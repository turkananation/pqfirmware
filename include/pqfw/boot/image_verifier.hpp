#ifndef PQFW_BOOT_IMAGE_VERIFIER_HPP
#define PQFW_BOOT_IMAGE_VERIFIER_HPP

// Verified boot image parser.
//
// The verifier is deliberately honest about its dependencies: the hash and
// signature primitives are injected interfaces. A stub implementation returns
// kUnsupported; the real pqcore-backed providers land in roadmap P3. The
// structural checks (header, lengths, hash comparison, SKU, SVN policy) are
// complete and tested.

#include "pqfw/boot/image_header.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace boot {

class IHashProvider {
 public:
  IHashProvider() = default;
  IHashProvider(const IHashProvider&) = delete;
  IHashProvider& operator=(const IHashProvider&) = delete;
  IHashProvider(IHashProvider&&) = delete;
  IHashProvider& operator=(IHashProvider&&) = delete;

  // Writes exactly kHashBytes to `digest_out`. The algorithm is the image
  // format's 32-byte hash; the pqcore-backed implementation uses SHA-256
  // because pqcore ABI 1 exposes no SHA3-256 entry point (recorded in
  // docs/ARCHITECTURE.md). The interface stays algorithm-agnostic.
  [[nodiscard]] virtual Result<void> hash32(ConstByteSpan data,
                                           ByteSpan digest_out) noexcept = 0;

 protected:
  ~IHashProvider() = default;
};

class ISignatureVerifier {
 public:
  ISignatureVerifier() = default;
  ISignatureVerifier(const ISignatureVerifier&) = delete;
  ISignatureVerifier& operator=(const ISignatureVerifier&) = delete;
  ISignatureVerifier(ISignatureVerifier&&) = delete;
  ISignatureVerifier& operator=(ISignatureVerifier&&) = delete;

  // Verifies `signature` over the header prefix plus the payload. Two spans
  // keep the message contiguous-free, so no copy or allocation is needed.
  [[nodiscard]] virtual Result<void> verify(
      SignatureAlgorithm algorithm, ConstByteSpan header_prefix,
      ConstByteSpan payload, ConstByteSpan signature) noexcept = 0;

 protected:
  ~ISignatureVerifier() = default;
};

// Default stub: no cryptographic verification is implemented in P2.
class StubSignatureVerifier final : public ISignatureVerifier {
 public:
  [[nodiscard]] Result<void> verify(SignatureAlgorithm algorithm,
                                   ConstByteSpan header_prefix,
                                   ConstByteSpan payload,
                                   ConstByteSpan signature) noexcept override;
};

struct VerifiedImage {
  u32 svn;
  u32 image_size;
  SignatureAlgorithm algorithm;
};

class ImageVerifier {
 public:
  ImageVerifier(IHashProvider& hash, ISignatureVerifier& signature) noexcept;

  ImageVerifier(const ImageVerifier&) = delete;
  ImageVerifier& operator=(const ImageVerifier&) = delete;
  ImageVerifier(ImageVerifier&&) = delete;
  ImageVerifier& operator=(ImageVerifier&&) = delete;
  ~ImageVerifier() = default;

  // `image` is the header followed by exactly image_size payload bytes.
  [[nodiscard]] Result<VerifiedImage> verify(ConstByteSpan image,
                                            u32 expected_sku_mask) noexcept;

 private:
  IHashProvider& hash_;
  ISignatureVerifier& signature_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_IMAGE_VERIFIER_HPP
