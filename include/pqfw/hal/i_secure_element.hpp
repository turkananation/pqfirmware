#ifndef PQFW_HAL_I_SECURE_ELEMENT_HPP
#define PQFW_HAL_I_SECURE_ELEMENT_HPP

// Tamper-resistant secure-element contract (monotonic counters).
//
// The SE holds one monotonic counter per domain. It never decrements and has
// no reset command. Mutual authentication uses a device-unique symmetric key
// provisioned in OTP and an HMAC challenge-response (KEY_MANAGEMENT R2-11).
//
// A counter below the OTP floor means the SE was rolled back: the operation
// must latch and refuse, never return the lower value.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

enum class SeDomain : u8 {
  kBoot = 0,
  kAttestation = 1,
  kSigning = 2,
  kRecovery = 3,
  kReserved = 4,
};

inline constexpr u32 kSeDomainCount = 5U;

[[nodiscard]] constexpr bool is_valid_se_domain(u32 domain) noexcept {
  return domain < kSeDomainCount;
}

// MAC used for the SE challenge-response. Production binds HMAC-SHA-256 over
// PQCore SHA-256; the simulation injects a deterministic stand-in. Kept in HAL
// so the BSP does not depend on the crypto layer.
class ISeMac {
 public:
  ISeMac() = default;
  ISeMac(const ISeMac&) = delete;
  ISeMac& operator=(const ISeMac&) = delete;
  ISeMac(ISeMac&&) = delete;
  ISeMac& operator=(ISeMac&&) = delete;

  // Writes exactly 32 bytes to `out`.
  [[nodiscard]] virtual Result<void> compute(ConstByteSpan key,
                                            ConstByteSpan data,
                                            ByteSpan out) noexcept = 0;

 protected:
  ~ISeMac() = default;
};

class ISecureElement {
 public:
  ISecureElement() = default;
  ISecureElement(const ISecureElement&) = delete;
  ISecureElement& operator=(const ISecureElement&) = delete;
  ISecureElement(ISecureElement&&) = delete;
  ISecureElement& operator=(ISecureElement&&) = delete;

  // Burns/loads the device authentication key. In production it comes from OTP.
  [[nodiscard]] virtual Result<void> provision_device_key(
      ConstByteSpan key) noexcept = 0;

  // Opens an authenticated session. The host sends a nonce and receives the
  // SE nonce; neither side accepts an unauthenticated counter value.
  [[nodiscard]] virtual Result<void> auth_init(ConstByteSpan host_nonce,
                                              ByteSpan se_nonce_out) noexcept = 0;
  // Verifies the host MAC and returns the SE MAC for mutual authentication.
  [[nodiscard]] virtual Result<void> auth_finish(ConstByteSpan host_mac,
                                                ByteSpan se_mac_out) noexcept = 0;

  [[nodiscard]] virtual Result<u32> counter_read(SeDomain domain) noexcept = 0;
  // Advances to `target` (never below the current value) and returns it.
  [[nodiscard]] virtual Result<u32> counter_advance_to(SeDomain domain,
                                                      u32 target) noexcept = 0;
  // OTP floor for a domain: a counter below it is a rollback.
  [[nodiscard]] virtual Result<void> set_otp_floor(SeDomain domain,
                                                   u32 floor) noexcept = 0;

  [[nodiscard]] virtual bool rollback_latched() const noexcept = 0;
  [[nodiscard]] virtual bool authenticated() const noexcept = 0;

 protected:
  ~ISecureElement() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_SECURE_ELEMENT_HPP
