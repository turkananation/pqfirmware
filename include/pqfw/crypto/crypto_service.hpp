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
  // LMS has no PQCore C ABI signing entry point; the HSS P0 rule defers any
  // stateful signing service until the remediation lands.
  kLmsSign = 0x0301,
  // SLH-DSA-SHA2-128f.
  kSlhDsaKeygen = 0x0400,
  kSlhDsaSign = 0x0401,
  kSlhDsaVerify = 0x0402,
  // Key management over vault handles (no secret leaves the vault).
  kKeyExportPublic = 0x0500,
  kKeyRelease = 0x0501,
  // Non-approved test-only echo used by host tests.
  kTestEcho = 0x7F01,
};

// Approved-mode classification for the service indicator. Only NIST-standard
// algorithms are listed as approved; the test echo is never approved.
constexpr bool is_approved_algorithm(ServiceId id) noexcept {
  switch (id) {
    case ServiceId::kSha256:
    case ServiceId::kSha3_256:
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
    case ServiceId::kSlhDsaKeygen:
    case ServiceId::kSlhDsaSign:
    case ServiceId::kSlhDsaVerify:
    case ServiceId::kKeyExportPublic:
    case ServiceId::kKeyRelease:
    case ServiceId::kLmsSign:
      return true;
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
    case ServiceId::kMlKem512Decaps:
    case ServiceId::kMlKem768Decaps:
    case ServiceId::kMlKem1024Decaps:
    case ServiceId::kMlDsa44Verify:
    case ServiceId::kMlDsa65Verify:
    case ServiceId::kMlDsa87Verify:
    case ServiceId::kSlhDsaVerify:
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
