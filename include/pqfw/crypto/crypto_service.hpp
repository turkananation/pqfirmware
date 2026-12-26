#ifndef PQFW_CRYPTO_CRYPTO_SERVICE_HPP
#define PQFW_CRYPTO_CRYPTO_SERVICE_HPP

// Cryptographic service front end.
//
// The real implementations live in pqcore behind the C ABI (roadmap P3).
// This layer defines the freestanding dispatcher, the approved/non-approved
// classification, and a stub backend so the protocol and FIPS layers can be
// built and tested without any cryptographic claim.
//
// No implementation here performs cryptography. A stub result of
// kUnsupported is the only outcome from StubCryptoBackend.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace crypto {

enum class ServiceId : u16 {
  kSha256 = 0x0001,
  kRandomBytes = 0x0002,
  kSha3_256 = 0x0003,
  kShake128 = 0x0004,
  kShake256 = 0x0005,
  // ML-KEM: 0x01 <operation> <parameter set>.
  kMlKem512Keygen = 0x0101,
  kMlKem768Keygen = 0x0102,
  kMlKem1024Keygen = 0x0103,
  kMlKem512Encaps = 0x0111,
  kMlKem768Encaps = 0x0112,
  kMlKem1024Encaps = 0x0113,
  kMlKem512Decaps = 0x0121,
  kMlKem768Decaps = 0x0122,
  kMlKem1024Decaps = 0x0123,
  // ML-DSA: 0x02 <operation> <parameter set>.
  kMlDsa44Keygen = 0x0201,
  kMlDsa65Keygen = 0x0202,
  kMlDsa87Keygen = 0x0203,
  kMlDsa44Sign = 0x0211,
  kMlDsa65Sign = 0x0212,
  kMlDsa87Sign = 0x0213,
  kMlDsa44Verify = 0x0221,
  kMlDsa65Verify = 0x0222,
  kMlDsa87Verify = 0x0223,
  // LMS/HSS verification only (stateful signing is never exposed).
  kLmsSign = 0x0301,      // reserved/blocked: PQCore exports no signing entry
  kLmsVerify = 0x0302,
  kHssVerify = 0x0303,
  // SLH-DSA (FIPS 205). 0x0400-0x0402 kept as SHA2-128f for wire compat.
  kSlhDsaKeygen = 0x0400,
  kSlhDsaSign = 0x0401,
  kSlhDsaVerify = 0x0402,
  kSlhDsaSha2_128fHashSign = 0x0403,
  kSlhDsaSha2_128fHashVerify = 0x0404,
  kSlhDsaSha2_128sKeygen = 0x0410,
  kSlhDsaSha2_128sSign = 0x0411,
  kSlhDsaSha2_128sVerify = 0x0412,
  kSlhDsaSha2_192sKeygen = 0x0420,
  kSlhDsaSha2_192sSign = 0x0421,
  kSlhDsaSha2_192sVerify = 0x0422,
  kSlhDsaSha2_192fKeygen = 0x0430,
  kSlhDsaSha2_192fSign = 0x0431,
  kSlhDsaSha2_192fVerify = 0x0432,
  kSlhDsaSha2_256sKeygen = 0x0440,
  kSlhDsaSha2_256sSign = 0x0441,
  kSlhDsaSha2_256sVerify = 0x0442,
  kSlhDsaSha2_256fKeygen = 0x0450,
  kSlhDsaSha2_256fSign = 0x0451,
  kSlhDsaSha2_256fVerify = 0x0452,
  kSlhDsaShake128sKeygen = 0x0460,
  kSlhDsaShake128sSign = 0x0461,
  kSlhDsaShake128sVerify = 0x0462,
  kSlhDsaShake128fKeygen = 0x0470,
  kSlhDsaShake128fSign = 0x0471,
  kSlhDsaShake128fVerify = 0x0472,
  kSlhDsaShake192sKeygen = 0x0480,
  kSlhDsaShake192sSign = 0x0481,
  kSlhDsaShake192sVerify = 0x0482,
  kSlhDsaShake192fKeygen = 0x0490,
  kSlhDsaShake192fSign = 0x0491,
  kSlhDsaShake192fVerify = 0x0492,
  kSlhDsaShake256sKeygen = 0x04A0,
  kSlhDsaShake256sSign = 0x04A1,
  kSlhDsaShake256sVerify = 0x04A2,
  kSlhDsaShake256fKeygen = 0x04B0,
  kSlhDsaShake256fSign = 0x04B1,
  kSlhDsaShake256fVerify = 0x04B2,
  // Key management over vault handles (no secret leaves the vault).
  kKeyExportPublic = 0x0500,
  kKeyRelease = 0x0501,
  // FN-DSA (non-approved / experimental; no signing exposed as approved).
  kFnDsa512Keygen = 0x0601,
  kFnDsa512Sign = 0x0602,
  kFnDsa512Verify = 0x0603,
  kFnDsa1024Keygen = 0x0611,
  kFnDsa1024Sign = 0x0612,
  kFnDsa1024Verify = 0x0613,
  // HQC (non-approved / experimental).
  kHqc128Keygen = 0x0701,
  kHqc128Encaps = 0x0702,
  kHqc128Decaps = 0x0703,
  kHqc192Keygen = 0x0711,
  kHqc192Encaps = 0x0712,
  kHqc192Decaps = 0x0713,
  kHqc256Keygen = 0x0721,
  kHqc256Encaps = 0x0722,
  kHqc256Decaps = 0x0723,
  // Non-approved test-only echo used by host tests.
  kTestEcho = 0x7F01,
};

// Approved-mode classification for the service indicator. Only NIST-standard
// algorithms are listed as approved; FN-DSA/HQC are non-approved (experimental)
// and the test echo is never approved. LMS/HSS verification is NIST SP 800-208.
constexpr bool is_approved_algorithm(ServiceId id) noexcept {
  switch (id) {
    case ServiceId::kSha256:
    case ServiceId::kSha3_256:
    case ServiceId::kShake128:
    case ServiceId::kShake256:
    case ServiceId::kRandomBytes:
    case ServiceId::kMlKem512Keygen:
    case ServiceId::kMlKem768Keygen:
    case ServiceId::kMlKem1024Keygen:
    case ServiceId::kMlKem512Encaps:
    case ServiceId::kMlKem768Encaps:
    case ServiceId::kMlKem1024Encaps:
    case ServiceId::kMlKem512Decaps:
    case ServiceId::kMlKem768Decaps:
    case ServiceId::kMlKem1024Decaps:
    case ServiceId::kMlDsa44Keygen:
    case ServiceId::kMlDsa65Keygen:
    case ServiceId::kMlDsa87Keygen:
    case ServiceId::kMlDsa44Sign:
    case ServiceId::kMlDsa65Sign:
    case ServiceId::kMlDsa87Sign:
    case ServiceId::kMlDsa44Verify:
    case ServiceId::kMlDsa65Verify:
    case ServiceId::kMlDsa87Verify:
    case ServiceId::kLmsSign:
    case ServiceId::kLmsVerify:
    case ServiceId::kHssVerify:
    case ServiceId::kSlhDsaKeygen:
    case ServiceId::kSlhDsaSign:
    case ServiceId::kSlhDsaVerify:
    case ServiceId::kSlhDsaSha2_128fHashSign:
    case ServiceId::kSlhDsaSha2_128fHashVerify:
    case ServiceId::kSlhDsaSha2_128sKeygen:
    case ServiceId::kSlhDsaSha2_128sSign:
    case ServiceId::kSlhDsaSha2_128sVerify:
    case ServiceId::kSlhDsaSha2_192sKeygen:
    case ServiceId::kSlhDsaSha2_192sSign:
    case ServiceId::kSlhDsaSha2_192sVerify:
    case ServiceId::kSlhDsaSha2_192fKeygen:
    case ServiceId::kSlhDsaSha2_192fSign:
    case ServiceId::kSlhDsaSha2_192fVerify:
    case ServiceId::kSlhDsaSha2_256sKeygen:
    case ServiceId::kSlhDsaSha2_256sSign:
    case ServiceId::kSlhDsaSha2_256sVerify:
    case ServiceId::kSlhDsaSha2_256fKeygen:
    case ServiceId::kSlhDsaSha2_256fSign:
    case ServiceId::kSlhDsaSha2_256fVerify:
    case ServiceId::kSlhDsaShake128sKeygen:
    case ServiceId::kSlhDsaShake128sSign:
    case ServiceId::kSlhDsaShake128sVerify:
    case ServiceId::kSlhDsaShake128fKeygen:
    case ServiceId::kSlhDsaShake128fSign:
    case ServiceId::kSlhDsaShake128fVerify:
    case ServiceId::kSlhDsaShake192sKeygen:
    case ServiceId::kSlhDsaShake192sSign:
    case ServiceId::kSlhDsaShake192sVerify:
    case ServiceId::kSlhDsaShake192fKeygen:
    case ServiceId::kSlhDsaShake192fSign:
    case ServiceId::kSlhDsaShake192fVerify:
    case ServiceId::kSlhDsaShake256sKeygen:
    case ServiceId::kSlhDsaShake256sSign:
    case ServiceId::kSlhDsaShake256sVerify:
    case ServiceId::kSlhDsaShake256fKeygen:
    case ServiceId::kSlhDsaShake256fSign:
    case ServiceId::kSlhDsaShake256fVerify:
    case ServiceId::kKeyExportPublic:
    case ServiceId::kKeyRelease:
      return true;
    case ServiceId::kFnDsa512Keygen:
    case ServiceId::kFnDsa512Sign:
    case ServiceId::kFnDsa512Verify:
    case ServiceId::kFnDsa1024Keygen:
    case ServiceId::kFnDsa1024Sign:
    case ServiceId::kFnDsa1024Verify:
    case ServiceId::kHqc128Keygen:
    case ServiceId::kHqc128Encaps:
    case ServiceId::kHqc128Decaps:
    case ServiceId::kHqc192Keygen:
    case ServiceId::kHqc192Encaps:
    case ServiceId::kHqc192Decaps:
    case ServiceId::kHqc256Keygen:
    case ServiceId::kHqc256Encaps:
    case ServiceId::kHqc256Decaps:
    case ServiceId::kTestEcho:
      return false;
  }
  return false;
}

// Deterministic operations may be repeated by a PCT; randomized ones may not.
constexpr bool is_deterministic(ServiceId id) noexcept {
  switch (id) {
    case ServiceId::kSha256:
    case ServiceId::kSha3_256:
    case ServiceId::kShake128:
    case ServiceId::kShake256:
    case ServiceId::kMlKem512Decaps:
    case ServiceId::kMlKem768Decaps:
    case ServiceId::kMlKem1024Decaps:
    case ServiceId::kMlDsa44Verify:
    case ServiceId::kMlDsa65Verify:
    case ServiceId::kMlDsa87Verify:
    case ServiceId::kLmsVerify:
    case ServiceId::kHssVerify:
    case ServiceId::kSlhDsaVerify:
    case ServiceId::kSlhDsaSha2_128fHashVerify:
    case ServiceId::kSlhDsaSha2_128sVerify:
    case ServiceId::kSlhDsaSha2_192sVerify:
    case ServiceId::kSlhDsaSha2_192fVerify:
    case ServiceId::kSlhDsaSha2_256sVerify:
    case ServiceId::kSlhDsaSha2_256fVerify:
    case ServiceId::kSlhDsaShake128sVerify:
    case ServiceId::kSlhDsaShake128fVerify:
    case ServiceId::kSlhDsaShake192sVerify:
    case ServiceId::kSlhDsaShake192fVerify:
    case ServiceId::kSlhDsaShake256sVerify:
    case ServiceId::kSlhDsaShake256fVerify:
    case ServiceId::kFnDsa512Verify:
    case ServiceId::kFnDsa1024Verify:
    case ServiceId::kHqc128Decaps:
    case ServiceId::kHqc192Decaps:
    case ServiceId::kHqc256Decaps:
    case ServiceId::kKeyExportPublic:
    case ServiceId::kKeyRelease:
    case ServiceId::kTestEcho:
      return true;
    case ServiceId::kRandomBytes:
    case ServiceId::kMlKem512Keygen:
    case ServiceId::kMlKem768Keygen:
    case ServiceId::kMlKem1024Keygen:
    case ServiceId::kMlKem512Encaps:
    case ServiceId::kMlKem768Encaps:
    case ServiceId::kMlKem1024Encaps:
    case ServiceId::kMlDsa44Keygen:
    case ServiceId::kMlDsa65Keygen:
    case ServiceId::kMlDsa87Keygen:
    case ServiceId::kMlDsa44Sign:
    case ServiceId::kMlDsa65Sign:
    case ServiceId::kMlDsa87Sign:
    case ServiceId::kSlhDsaKeygen:
    case ServiceId::kSlhDsaSign:
    case ServiceId::kSlhDsaSha2_128fHashSign:
    case ServiceId::kSlhDsaSha2_128sKeygen:
    case ServiceId::kSlhDsaSha2_128sSign:
    case ServiceId::kSlhDsaSha2_192sKeygen:
    case ServiceId::kSlhDsaSha2_192sSign:
    case ServiceId::kSlhDsaSha2_192fKeygen:
    case ServiceId::kSlhDsaSha2_192fSign:
    case ServiceId::kSlhDsaSha2_256sKeygen:
    case ServiceId::kSlhDsaSha2_256sSign:
    case ServiceId::kSlhDsaSha2_256fKeygen:
    case ServiceId::kSlhDsaSha2_256fSign:
    case ServiceId::kSlhDsaShake128sKeygen:
    case ServiceId::kSlhDsaShake128sSign:
    case ServiceId::kSlhDsaShake128fKeygen:
    case ServiceId::kSlhDsaShake128fSign:
    case ServiceId::kSlhDsaShake192sKeygen:
    case ServiceId::kSlhDsaShake192sSign:
    case ServiceId::kSlhDsaShake192fKeygen:
    case ServiceId::kSlhDsaShake192fSign:
    case ServiceId::kSlhDsaShake256sKeygen:
    case ServiceId::kSlhDsaShake256sSign:
    case ServiceId::kSlhDsaShake256fKeygen:
    case ServiceId::kSlhDsaShake256fSign:
    case ServiceId::kFnDsa512Keygen:
    case ServiceId::kFnDsa512Sign:
    case ServiceId::kFnDsa1024Keygen:
    case ServiceId::kFnDsa1024Sign:
    case ServiceId::kHqc128Keygen:
    case ServiceId::kHqc128Encaps:
    case ServiceId::kHqc192Keygen:
    case ServiceId::kHqc192Encaps:
    case ServiceId::kHqc256Keygen:
    case ServiceId::kHqc256Encaps:
    case ServiceId::kLmsSign:
      return false;
  }
  return false;
}

struct CryptoOutcome {
  bool approved;
  u32 written;
};

class ICryptoBackend {
 public:
  ICryptoBackend() = default;
  ICryptoBackend(const ICryptoBackend&) = delete;
  ICryptoBackend& operator=(const ICryptoBackend&) = delete;
  ICryptoBackend(ICryptoBackend&&) = delete;
  ICryptoBackend& operator=(ICryptoBackend&&) = delete;

  [[nodiscard]] virtual Result<void> execute(ServiceId id, ConstByteSpan in,
                                            ByteSpan out,
                                            u32& written) noexcept = 0;

 protected:
  ~ICryptoBackend() = default;
};

class CryptoService {
 public:
  explicit CryptoService(ICryptoBackend& backend) noexcept : backend_(backend) {}

  CryptoService(const CryptoService&) = delete;
  CryptoService& operator=(const CryptoService&) = delete;
  CryptoService(CryptoService&&) = delete;
  CryptoService& operator=(CryptoService&&) = delete;
  ~CryptoService() = default;

  [[nodiscard]] Result<CryptoOutcome> execute(ServiceId id, ConstByteSpan in,
                                             ByteSpan out) noexcept;

  [[nodiscard]] static bool is_approved(ServiceId id) noexcept {
    return is_approved_algorithm(id);
  }

 private:
  ICryptoBackend& backend_;
};

// Returns kUnsupported for every request. No cryptography is implemented in
// this phase, and the stub never fabricates output.
class StubCryptoBackend final : public ICryptoBackend {
 public:
  [[nodiscard]] Result<void> execute(ServiceId id, ConstByteSpan in,
                                    ByteSpan out, u32& written) noexcept override;
};

// Test-only backend: copies min(in, out) bytes. Not an algorithm.
class TestEchoBackend final : public ICryptoBackend {
 public:
  [[nodiscard]] Result<void> execute(ServiceId id, ConstByteSpan in,
                                    ByteSpan out, u32& written) noexcept override;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_CRYPTO_SERVICE_HPP
