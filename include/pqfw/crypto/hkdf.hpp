#ifndef PQFW_CRYPTO_HKDF_HPP
#define PQFW_CRYPTO_HKDF_HPP

// HKDF-SHA-256 (RFC 5869) over an injected HMAC, plus the central label
// registry (KEY_MANAGEMENT locked decision 10 and R2-14).
//
// The HMAC is an interface because the production binding is PQCore's
// SHA-256 through the module C ABI; host tests inject a deterministic MAC that
// is explicitly not cryptography. No unlabeled derivation is permitted: the
// helpers take a label from the registry.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace crypto {

class IHmacSha256 {
 public:
  IHmacSha256() = default;
  IHmacSha256(const IHmacSha256&) = delete;
  IHmacSha256& operator=(const IHmacSha256&) = delete;
  IHmacSha256(IHmacSha256&&) = delete;
  IHmacSha256& operator=(IHmacSha256&&) = delete;

  // Writes exactly 32 bytes to `out`.
  [[nodiscard]] virtual Result<void> compute(ConstByteSpan key,
                                            ConstByteSpan data,
                                            ByteSpan out) noexcept = 0;

 protected:
  ~IHmacSha256() = default;
};

inline constexpr usize kHmacSha256Bytes = 32U;

// RFC 5869 section 2.2: PRK = HMAC(salt, IKM).
[[nodiscard]] Result<void> hkdf_extract(IHmacSha256& hmac, ConstByteSpan salt,
                                       ConstByteSpan ikm,
                                       ByteSpan prk_out) noexcept;

// RFC 5869 section 2.3: OKM = T(1) || T(2) || ...
[[nodiscard]] Result<void> hkdf_expand(IHmacSha256& hmac, ConstByteSpan prk,
                                      ConstByteSpan info,
                                      ByteSpan okm_out) noexcept;

// Extract then expand with one registry label as the info input.
[[nodiscard]] Result<void> hkdf_sha256(IHmacSha256& hmac, ConstByteSpan salt,
                                      ConstByteSpan ikm, const char* label,
                                      ByteSpan okm_out) noexcept;

// The single label registry. Every derivation names its purpose; two
// purposes can never share a label (compile-time uniqueness below).
struct HkdfLabel {
  const char* name;
  const char* label;
};

inline constexpr HkdfLabel kHkdfLabels[] = {
    {"kek", "PQFW/fw/v1/kek"},
    {"journal-mac", "PQFW/fw/v1/journal-mac"},
    {"attestation", "PQFW/fw/v1/attestation"},
    {"vault-wrap", "PQFW/fw/v1/vault-wrap"},
    {"se-auth", "PQFW/fw/v1/se-auth"},
};

constexpr bool labels_unique() noexcept {
  for (usize left = 0U; left < sizeof(kHkdfLabels) / sizeof(kHkdfLabels[0]);
       ++left) {
    for (usize right = left + 1U;
         right < sizeof(kHkdfLabels) / sizeof(kHkdfLabels[0]); ++right) {
      const char* a = kHkdfLabels[left].label;
      const char* b = kHkdfLabels[right].label;
      usize index = 0U;
      bool equal = true;
      while (a[index] != '\0' || b[index] != '\0') {
        if (a[index] != b[index]) {
          equal = false;
          break;
        }
        ++index;
      }
      if (equal) {
        return false;
      }
    }
  }
  return true;
}

static_assert(labels_unique(), "HKDF labels must be unique");

// Returns the label for a registered purpose, or an empty span.
[[nodiscard]] ConstByteSpan hkdf_label(const char* name) noexcept;

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_HKDF_HPP
