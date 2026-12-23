#ifndef PQFW_BOOT_PROVISIONING_HPP
#define PQFW_BOOT_PROVISIONING_HPP

// Production root provisioning, software path.
//
//   PUF root (OTP helper data; one-way OTP fallback)
//     -> KEK       HKDF-SHA-256, label "kek"
//     -> journal MAC key   label "journal-mac"  -> vault
//     -> attestation key   label "attestation"  -> vault
//     -> public attestation digest exported (public only)
//     -> provisioning-complete OTP flag
//     -> lifecycle Provisioned
//
// Every step is idempotent and resumable: a power loss between steps leaves
// the device re-runnable, and the complete flag is the single commit. A
// half-provisioned device is one without the flag, which boot treats as
// unprovisioned. De-provisioning is refused (OTP is one-way).
//
// This is a model: the HKDF/HMAC and hash are injected, the attestation
// "public key" is a digest of the derived seed, and the vault is the host
// model. The hardware path (PUF characterization, PQFoundry OTP burn ceremony,
// secure element) is documented, not claimed.

#include <array>

#include "pqfw/boot/device_lifecycle.hpp"
#include "pqfw/boot/otp_map.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/hkdf.hpp"
#include "pqfw/crypto/pqcore_key_service.hpp"
#include "pqfw/hal/i_otp.hpp"
#include "pqfw/hal/i_puf.hpp"
#include "pqfw/hal/i_secure_element.hpp"

namespace pqfw {
namespace boot {

struct ProvisioningConfig {
  hal::PufConfig puf;      // measured R/B/threshold/noise, no defaults
  u32 attestation_height;  // 10 for the attestation key
  bool allow_otp_fallback;
};

struct ProvisioningExport {
  std::array<u8, 32> public_digest;  // public only
  u32 attestation_height;
  u32 domain_floor_max;
};

// A floor recorded next to a journal/key record. If the secure element's
// counter for that domain is below it, the SE was rolled back.
struct DomainBindingRecord {
  u32 domain;
  u32 recorded_floor;
};

[[nodiscard]] Result<void> check_domain_binding(
    const DomainBindingRecord& record, hal::ISecureElement& se) noexcept;

class IProvisioningHash {
 public:
  IProvisioningHash() = default;
  IProvisioningHash(const IProvisioningHash&) = delete;
  IProvisioningHash& operator=(const IProvisioningHash&) = delete;
  IProvisioningHash(IProvisioningHash&&) = delete;
  IProvisioningHash& operator=(IProvisioningHash&&) = delete;

  [[nodiscard]] virtual Result<void> hash32(ConstByteSpan data,
                                           ByteSpan out) noexcept = 0;

 protected:
  ~IProvisioningHash() = default;
};

enum class ProvisioningStep : u32 {
  kPufEnroll = 0,
  kPufReproduce = 1,
  kKekDerive = 2,
  kJournalKey = 3,
  kAttestationKey = 4,
  kPublicExport = 5,
  kMarkComplete = 6,
  kLifecycleAdvance = 7,
  kCount = 8,
};

class Provisioning {
 public:
  static constexpr u32 kRootBytes = 32U;
  static constexpr u32 kDerivedBytes = 32U;
  // Root/helper region layout (words): helper data at 0, OTP fallback root at
  // 80, helper byte length at 88, root source flags at 89.
  static constexpr u32 kFallbackRootIndex = 80U;
  static constexpr u32 kHelperLengthIndex = 88U;
  static constexpr u32 kRootSourceIndex = 89U;
  static constexpr u32 kMaxHelperBytes = kFallbackRootIndex * 4U;
  static constexpr u32 kSourcePuf = 1U;
  static constexpr u32 kSourceOtpFallback = 2U;

  Provisioning(hal::IPuf& puf, hal::IOtp& otp, OtpMap& map,
               crypto::KeyVault& vault, crypto::IHmacSha256& hmac,
               IProvisioningHash& hash, DeviceLifecycle& lifecycle) noexcept;

  Provisioning(const Provisioning&) = delete;
  Provisioning& operator=(const Provisioning&) = delete;
  Provisioning(Provisioning&&) = delete;
  Provisioning& operator=(Provisioning&&) = delete;
  ~Provisioning() = default;

  [[nodiscard]] Result<ProvisioningExport> provision(
      const ProvisioningConfig& config) noexcept;

  // OTP is one-way: there is no de-provisioning path.
  [[nodiscard]] Result<void> deprovision() noexcept {
    return Error::kPolicyDenied;
  }

  [[nodiscard]] u32 steps_completed() const noexcept { return steps_; }
  void reset_step_count() noexcept { steps_ = 0U; }

  // Test-only deterministic power-loss point: the step at this ordinal
  // returns kTimeout before doing anything.
  void set_crash_after(u32 steps) noexcept { crash_after_ = steps; }

 private:
  [[nodiscard]] Result<void> gate(ProvisioningStep step) noexcept;
  [[nodiscard]] Result<void> ensure_region(OtpMap::Region region) noexcept;
  [[nodiscard]] Result<void> load_or_make_helper() noexcept;
  [[nodiscard]] Result<void> reproduce_root() noexcept;
  [[nodiscard]] Result<void> zeroize_attempt() noexcept;

  hal::IPuf& puf_;
  hal::IOtp& otp_;
  OtpMap& map_;
  crypto::KeyVault& vault_;
  crypto::IHmacSha256& hmac_;
  IProvisioningHash& hash_;
  DeviceLifecycle& lifecycle_;
  std::array<u32, 4U> created_handles_;
  u32 created_count_;
  std::array<u8, OtpMap::kRootHelperWords * 4U> helper_;
  u32 helper_length_;
  std::array<u8, kRootBytes> root_;
  std::array<u8, kDerivedBytes> kek_;
  ProvisioningExport export_;
  u32 steps_;
  u32 crash_after_;
  bool fallback_;
  bool fallback_allowed_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_PROVISIONING_HPP
