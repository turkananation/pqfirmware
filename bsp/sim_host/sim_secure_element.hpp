#ifndef PQFW_BSP_SIM_HOST_SIM_SECURE_ELEMENT_HPP
#define PQFW_BSP_SIM_HOST_SIM_SECURE_ELEMENT_HPP

// Secure-element model: per-domain monotonic counters with mutual
// authentication over an injected HMAC (production binds HMAC-SHA-256;
// tests inject a deterministic MAC that is not cryptography).
//
// The counter store is external and persistent, so destroying and rebuilding
// the SecureElementSim models a reboot: counters, OTP floors and the rollback
// latch survive. Nothing here is a silicon, wear or tamper-resistance claim.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_secure_element.hpp"

namespace pqfw {
namespace bsp {

struct SePersistentStore {
  std::array<u32, hal::kSeDomainCount> counters;
  std::array<u32, hal::kSeDomainCount> otp_floors;
  bool rollback_latched;
  u32 auth_failures;
  u64 nonce_state;

  SePersistentStore() noexcept
      : counters{}, otp_floors{}, rollback_latched(false), auth_failures(0U),
        nonce_state(0x5345'5F53'544F'5245ULL) {}
};

// The two halves of the mutual-authentication transcript. Both are HMACs over
// the device key; the host computes one, the device the other.
[[nodiscard]] Result<void> se_host_mac(hal::ISeMac& hmac,
                                      ConstByteSpan device_key,
                                      ConstByteSpan host_nonce,
                                      ConstByteSpan se_nonce,
                                      ByteSpan out) noexcept;
[[nodiscard]] Result<void> se_device_mac(hal::ISeMac& hmac,
                                        ConstByteSpan device_key,
                                        ConstByteSpan se_nonce,
                                        ConstByteSpan host_nonce,
                                        ByteSpan out) noexcept;

class SecureElementSim final : public hal::ISecureElement {
 public:
  static constexpr u32 kNonceBytes = 16U;
  static constexpr u32 kDeviceKeyBytes = 32U;
  static constexpr u32 kMacBytes = 32U;

  SecureElementSim(SePersistentStore& store, hal::ISeMac& hmac) noexcept;

  [[nodiscard]] Result<void> provision_device_key(
      ConstByteSpan key) noexcept override;
  [[nodiscard]] Result<void> auth_init(ConstByteSpan host_nonce,
                                      ByteSpan se_nonce_out) noexcept override;
  [[nodiscard]] Result<void> auth_finish(ConstByteSpan host_mac,
                                        ByteSpan se_mac_out) noexcept override;
  [[nodiscard]] Result<u32> counter_read(hal::SeDomain domain) noexcept override;
  [[nodiscard]] Result<u32> counter_advance_to(hal::SeDomain domain,
                                              u32 target) noexcept override;
  [[nodiscard]] Result<void> set_otp_floor(hal::SeDomain domain,
                                          u32 floor) noexcept override;

  [[nodiscard]] bool rollback_latched() const noexcept override {
    return store_.rollback_latched;
  }
  [[nodiscard]] bool authenticated() const noexcept override {
    return authenticated_;
  }

  // Test view of the OTP-provisioned device key (never exported in firmware).
  [[nodiscard]] ConstByteSpan device_key_for_test() const noexcept {
    return ConstByteSpan(device_key_.data(), device_key_.size());
  }

 private:
  [[nodiscard]] u64 next_nonce(u64& state) const noexcept;

  SePersistentStore& store_;
  hal::ISeMac& hmac_;
  std::array<u8, kDeviceKeyBytes> device_key_;
  std::array<u8, kNonceBytes> host_nonce_;
  std::array<u8, kNonceBytes> se_nonce_;
  bool key_provisioned_;
  bool authenticated_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_SECURE_ELEMENT_HPP
