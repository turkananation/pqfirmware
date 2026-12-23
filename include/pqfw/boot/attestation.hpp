#ifndef PQFW_BOOT_ATTESTATION_HPP
#define PQFW_BOOT_ATTESTATION_HPP

// Measured-boot attestation quote.
//
// A quote binds the sealed measurement log to a caller nonce, the image SVN
// and a signature algorithm, then signs it. The canonical signed message is a
// fixed-size big-endian body:
//
//   offset  size  field
//   0       4     version (1)
//   4       4     image SVN
//   8       4     measurement stage count
//   12      4     signature algorithm id (SignatureAlgorithm)
//   16      32    nonce (the challenger's freshness value)
//   48      32    measurement digest (MeasurementLog::final_digest)
//
// A quote is only produced from a sealed, non-empty log: an unsealed log could
// still change after the quote is signed. Signing is injected (ISignatureSigner)
// so the firmware never implements cryptography itself: ML-DSA where the stack
// allows it, LMS on RV32. Verification is the challenger's job and is exposed
// as a callback so a consumer can bind the platform verifier.
//
// No secret key material is handled here; the signer owns it.

#include <array>

#include "pqfw/boot/image_header.hpp"
#include "pqfw/boot/measured_boot.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace boot {

inline constexpr u32 kQuoteVersion = 1U;
inline constexpr usize kQuoteNonceBytes = 32U;
inline constexpr usize kQuoteBodyBytes = 4U * 4U + kQuoteNonceBytes + pqfw::kHashBytes;
// Upper bound for any supported signature (ML-DSA-65 is 3309 bytes, a
// two-level HSS is about 3 KiB, LMS h=10 is 1452 bytes).
inline constexpr usize kMaxQuoteSignatureBytes = 4096U;
inline constexpr usize kMaxQuoteBytes = kQuoteBodyBytes + kMaxQuoteSignatureBytes;

struct QuoteBody {
  u32 version;
  u32 svn;
  u32 stage_count;
  u32 algorithm;
  std::array<u8, kQuoteNonceBytes> nonce;
  std::array<u8, pqfw::kHashBytes> measurement;
};

static_assert(kQuoteBodyBytes == 80U, "quote body layout");

[[nodiscard]] Result<void> encode_quote_body(const QuoteBody& body,
                                             ByteSpan out) noexcept;
[[nodiscard]] Result<QuoteBody> decode_quote_body(ConstByteSpan in) noexcept;

// Signature producer. The implementation owns its key and reports its
// algorithm so the quote declares what actually signed it.
class ISignatureSigner {
 public:
  ISignatureSigner() = default;
  ISignatureSigner(const ISignatureSigner&) = delete;
  ISignatureSigner& operator=(const ISignatureSigner&) = delete;
  ISignatureSigner(ISignatureSigner&&) = delete;
  ISignatureSigner& operator=(ISignatureSigner&&) = delete;

  [[nodiscard]] virtual SignatureAlgorithm algorithm() const noexcept = 0;

  // Signs `message` into `signature_out` and returns the signature length.
  [[nodiscard]] virtual Result<u32> sign(ConstByteSpan message,
                                        ByteSpan signature_out) noexcept = 0;

 protected:
  ~ISignatureSigner() = default;
};

// Builds the quote body from a sealed log without signing it.
[[nodiscard]] Result<QuoteBody> build_quote_body(
    const MeasurementLog& log, ConstByteSpan nonce, u32 svn,
    SignatureAlgorithm algorithm, IHashProvider& hash) noexcept;

// Signs a quote into `out` and returns its total length:
// body (kQuoteBodyBytes) || signature. Requires a sealed, non-empty log, a
// 32-byte nonce and enough output space.
[[nodiscard]] Result<usize> sign_quote(const MeasurementLog& log,
                                      ConstByteSpan nonce, u32 svn,
                                      IHashProvider& hash,
                                      ISignatureSigner& signer,
                                      ByteSpan out) noexcept;

// Signature check callback: verifies `signature` over `message` for
// `algorithm`. Implementations bind the platform verifier and its public key.
using QuoteVerifyFn = Result<void> (*)(void* context, u32 algorithm,
                                       ConstByteSpan message,
                                       ConstByteSpan signature) noexcept;

// Validates a signed quote's structure, SVN and nonce, then verifies its
// signature through the callback.
[[nodiscard]] Result<void> verify_quote(ConstByteSpan quote, u32 expected_svn,
                                        ConstByteSpan expected_nonce,
                                        QuoteVerifyFn verify,
                                        void* context) noexcept;

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_ATTESTATION_HPP
