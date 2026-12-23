// Production-root provisioning software path: PUF model, secure-element
// counters, OTP map, HKDF-labeled derivation, resumable provisioning and the
// tamper matrix. Host simulation only; no silicon, FIPS or CC claim.

#include <array>

#include "common/mmio_otp.hpp"
#include "pqfw/boot/device_lifecycle.hpp"
#include "pqfw/boot/otp_map.hpp"
#include "pqfw/boot/provisioning.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/hkdf.hpp"
#include "pqfw/crypto/pqcore_key_service.hpp"
#include "pqfw/hal/i_secure_element.hpp"
#include "sim_host/sim_mmio.hpp"
#include "sim_host/sim_otp.hpp"
#include "sim_host/sim_puf.hpp"
#include "sim_host/sim_secure_element.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Error;
using pqfw::Result;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::boot::check_domain_binding;
using pqfw::boot::DeviceLifecycle;
using pqfw::boot::DeviceLifecycleState;
using pqfw::boot::DomainBindingRecord;
using pqfw::boot::OtpMap;
using pqfw::boot::Provisioning;
using pqfw::boot::ProvisioningConfig;
using pqfw::boot::ProvisioningExport;
using pqfw::crypto::IHmacSha256;
using pqfw::crypto::KeyKind;
using pqfw::crypto::KeySlotTable;
using pqfw::crypto::KeyVault;
using pqfw::hal::SeDomain;

// Deterministic stand-in MAC. NOT HMAC-SHA-256 and not cryptography: the
// production binding is PQCore SHA-256 through the module C ABI. It satisfies
// both the HKDF and the secure-element MAC contracts.
class TestHmac final : public IHmacSha256, public pqfw::hal::ISeMac {
 public:
  [[nodiscard]] Result<void> compute(ConstByteSpan key,
                                    ConstByteSpan data,
                                    ByteSpan out) noexcept override {
    if (out.size() != pqfw::crypto::kHmacSha256Bytes) {
      return Error::kInvalidLength;
    }
    u32 state = 0x811C9DC5U;
    for (usize index = 0U; index < key.size(); ++index) {
      state = (state ^ key[index]) * 16777619U;
    }
    for (usize index = 0U; index < data.size(); ++index) {
      state = (state ^ data[index]) * 16777619U;
    }
    for (usize index = 0U; index < out.size(); ++index) {
      state = state * 1664525U + 1013904223U;
      out[index] = static_cast<u8>(state >> 24U);
    }
    return {};
  }
};

// Deterministic stand-in hash (same limit note as TestHmac).
class TestHash final : public pqfw::boot::IProvisioningHash {
 public:
  [[nodiscard]] Result<void> hash32(ConstByteSpan data,
                                   ByteSpan out) noexcept override {
    if (out.size() != 32U) {
      return Error::kInvalidLength;
    }
    u32 state = 0x1234ABCDU;
    for (usize index = 0U; index < data.size(); ++index) {
      state = (state ^ data[index]) * 16777619U;
    }
    for (usize index = 0U; index < out.size(); ++index) {
      state = state * 1664525U + 1013904223U;
      out[index] = static_cast<u8>(state >> 24U);
    }
    return {};
  }
};

pqfw::hal::PufConfig puf_config(u32 noise) {
  return pqfw::hal::PufConfig{4U, 3U, 400U, noise};
}

struct Fixture {
  pqfw::bsp::SimOtp otp;
  KeySlotTable keys;
  // The vault keeps secrets only in caller-supplied storage (the CSP region
  // in production); metadata lives inside the vault object.
  std::array<pqfw::u8, KeyVault::kStorageBytes> vault_storage;
  KeyVault vault;
  TestHmac hmac;
  TestHash hash;
  pqfw::bsp::PufSim puf;
  pqfw::bsp::SePersistentStore se_store;
  pqfw::bsp::SecureElementSim se;
  OtpMap map;
  DeviceLifecycle lifecycle;
  Provisioning provisioning;

  Fixture()
      : otp(), keys(), vault_storage(),
        vault(keys, ByteSpan(vault_storage.data(), vault_storage.size())),
        hmac(), hash(), puf(0x12345678U), se_store(),
        se(se_store, hmac), map(otp, 0U),
        lifecycle(otp, OtpMap::kReservedBase + 16U),
        provisioning(puf, otp, map, vault, hmac, hash, lifecycle) {}

  ProvisioningConfig config(u32 noise = 0U, bool fallback = false) {
    return ProvisioningConfig{puf_config(noise), 10U, fallback};
  }
};

void fill_key(std::array<u8, 32>& key, u8 seed) {
  for (usize index = 0U; index < key.size(); ++index) {
    key[index] = static_cast<u8>((seed + index * 7U) & 0xFFU);
  }
}

void authenticate(pqfw::bsp::SecureElementSim& se, TestHmac& hmac,
                  ConstByteSpan device_key) {
  std::array<u8, 16> host_nonce{};
  std::array<u8, 16> se_nonce{};
  for (usize index = 0U; index < host_nonce.size(); ++index) {
    host_nonce[index] = static_cast<u8>(0x40U + index);
  }
  PQFW_CHECK(se
                 .auth_init(ConstByteSpan(host_nonce.data(), host_nonce.size()),
                            ByteSpan(se_nonce.data(), se_nonce.size()))
                 .is_ok());
  std::array<u8, 32> host_mac{};
  PQFW_CHECK(pqfw::bsp::se_host_mac(
                 hmac, device_key, ConstByteSpan(host_nonce.data(), host_nonce.size()),
                 ConstByteSpan(se_nonce.data(), se_nonce.size()),
                 ByteSpan(host_mac.data(), host_mac.size()))
                 .is_ok());
  std::array<u8, 32> se_mac{};
  PQFW_CHECK(se
                 .auth_finish(ConstByteSpan(host_mac.data(), host_mac.size()),
                              ByteSpan(se_mac.data(), se_mac.size()))
                 .is_ok());
  std::array<u8, 32> expected{};
  PQFW_CHECK(pqfw::bsp::se_device_mac(
                 hmac, device_key, ConstByteSpan(se_nonce.data(), se_nonce.size()),
                 ConstByteSpan(host_nonce.data(), host_nonce.size()),
                 ByteSpan(expected.data(), expected.size()))
                 .is_ok());
  PQFW_CHECK(se_mac == expected);  // mutual: the host checks the SE too
  PQFW_CHECK(se.authenticated());
}

void test_otp_map() {
  pqfw::bsp::SimOtp otp;
  OtpMap map(otp, 0U);
  PQFW_CHECK(map.initialize().is_ok());
  const OtpMap::Region root = OtpMap::Region::kRootHelper;
  PQFW_CHECK(map.read(root, 0U).error() == Error::kPolicyDenied);
  PQFW_CHECK(map.claim(root).is_ok());
  PQFW_CHECK(map.claim(root).error() == Error::kInvalidState);
  PQFW_CHECK(map.enable(root).is_ok());
  PQFW_CHECK(map.is_enabled(root).value());
  PQFW_CHECK(map.write(root, 0U, 0x5U).is_ok());
  PQFW_CHECK(map.write(root, 0U, 0x7U).is_ok());  // only set bits
  PQFW_CHECK(map.write(root, 0U, 0x4U).error() == Error::kInvalidArgument);
  PQFW_CHECK(map.read(root, 0U).value() == 0x7U);
  PQFW_CHECK(map.read(root, OtpMap::kRootHelperWords).error() ==
             Error::kOutOfRange);
  PQFW_CHECK(map.read(OtpMap::Region::kReservedPool, 0U).error() ==
             Error::kPolicyDenied);
  PQFW_CHECK(map.provisioning_complete().value() == false);
  PQFW_CHECK(map.mark_provisioning_complete().is_ok());
  PQFW_CHECK(map.provisioning_complete().value());

  // The MMIO-backed adapter exposes the same one-way semantics on RV32-style
  // register windows (host-tested over SimMmio; qemu has no PQForge device).
  pqfw::bsp::SimMmio mmio;
  pqfw::bsp::MmioOtp mmio_otp(mmio, pqfw::abi::hal_regs::kOtpAbsoluteOffset,
                             OtpMap::kTotalWords);
  OtpMap mmio_map(mmio_otp, 0U);
  PQFW_CHECK(mmio_map.initialize().is_ok());
  PQFW_CHECK(mmio_map.claim(OtpMap::Region::kDomain0).is_ok());
  PQFW_CHECK(mmio_map.enable(OtpMap::Region::kDomain0).is_ok());
  PQFW_CHECK(mmio_map.write(OtpMap::Region::kDomain0, 0U, 0xAU).is_ok());
  PQFW_CHECK(mmio_map.write(OtpMap::Region::kDomain0, 0U, 0xEU).is_ok());
  PQFW_CHECK(mmio_map.write(OtpMap::Region::kDomain0, 0U, 0x4U).error() ==
             Error::kInvalidArgument);
  PQFW_CHECK(mmio_map.read(OtpMap::Region::kDomain0, 0U).value() == 0xEU);
}

void test_hkdf_labels() {
  TestHmac hmac;
  std::array<u8, 32> okm{};
  const std::array<u8, 16> ikm{1U, 2U, 3U, 4U};
  PQFW_CHECK(pqfw::crypto::hkdf_sha256(
                 hmac, ConstByteSpan(), ConstByteSpan(ikm.data(), ikm.size()),
                 "kek", ByteSpan(okm.data(), okm.size()))
                 .is_ok());
  std::array<u8, 32> other{};
  PQFW_CHECK(pqfw::crypto::hkdf_sha256(
                 hmac, ConstByteSpan(), ConstByteSpan(ikm.data(), ikm.size()),
                 "attestation", ByteSpan(other.data(), other.size()))
                 .is_ok());
  PQFW_CHECK(okm != other);  // labels separate the derivations
  PQFW_CHECK(!pqfw::crypto::hkdf_label("kek").empty());
  PQFW_CHECK(pqfw::crypto::hkdf_label("no-such-purpose").empty());
  PQFW_CHECK(pqfw::crypto::hkdf_sha256(
                 hmac, ConstByteSpan(), ConstByteSpan(ikm.data(), ikm.size()),
                 "no-such-purpose", ByteSpan(okm.data(), okm.size()))
                 .error() == Error::kInvalidArgument);
}

void test_secure_element() {
  // Authentication happy path with mutual MACs.
  {
    pqfw::bsp::SePersistentStore store;
    TestHmac hmac;
    pqfw::bsp::SecureElementSim se(store, hmac);
    std::array<u8, 32> device_key{};
    fill_key(device_key, 0x10U);
    PQFW_CHECK(se
                   .provision_device_key(
                       ConstByteSpan(device_key.data(), device_key.size()))
                   .is_ok());
    PQFW_CHECK(se.counter_read(SeDomain::kBoot).error() == Error::kPolicyDenied);
    authenticate(se, hmac, ConstByteSpan(device_key.data(), device_key.size()));
    PQFW_CHECK(se.counter_read(SeDomain::kBoot).value() == 0U);
    PQFW_CHECK(se
                   .counter_read(static_cast<SeDomain>(9U))
                   .error() == Error::kInvalidArgument);
  }
  // Wrong device key: authentication fails and is counted.
  {
    pqfw::bsp::SePersistentStore store;
    TestHmac hmac;
    pqfw::bsp::SecureElementSim se(store, hmac);
    std::array<u8, 32> device_key{};
    fill_key(device_key, 0x20U);
    std::array<u8, 32> wrong_key{};
    fill_key(wrong_key, 0x99U);
    PQFW_CHECK(se
                   .provision_device_key(
                       ConstByteSpan(device_key.data(), device_key.size()))
                   .is_ok());
    std::array<u8, 16> host_nonce{};
    std::array<u8, 16> se_nonce{};
    PQFW_CHECK(se
                   .auth_init(ConstByteSpan(host_nonce.data(), host_nonce.size()),
                              ByteSpan(se_nonce.data(), se_nonce.size()))
                   .is_ok());
    std::array<u8, 32> host_mac{};
    PQFW_CHECK(pqfw::bsp::se_host_mac(
                   hmac, ConstByteSpan(wrong_key.data(), wrong_key.size()),
                   ConstByteSpan(host_nonce.data(), host_nonce.size()),
                   ConstByteSpan(se_nonce.data(), se_nonce.size()),
                   ByteSpan(host_mac.data(), host_mac.size()))
                   .is_ok());
    std::array<u8, 32> se_mac{};
    PQFW_CHECK(se
                   .auth_finish(ConstByteSpan(host_mac.data(), host_mac.size()),
                                ByteSpan(se_mac.data(), se_mac.size()))
                   .error() == Error::kAuthenticationFailed);
    PQFW_CHECK(store.auth_failures == 1U);
    PQFW_CHECK(!se.authenticated());
  }
  // Rollback latches; a domain never decrements.
  {
    pqfw::bsp::SePersistentStore store;
    TestHmac hmac;
    pqfw::bsp::SecureElementSim se(store, hmac);
    std::array<u8, 32> device_key{};
    fill_key(device_key, 0x30U);
    PQFW_CHECK(se
                   .provision_device_key(
                       ConstByteSpan(device_key.data(), device_key.size()))
                   .is_ok());
    authenticate(se, hmac, ConstByteSpan(device_key.data(), device_key.size()));
    PQFW_CHECK(se.counter_advance_to(SeDomain::kSigning, 5U).value() == 5U);
    PQFW_CHECK(se.counter_advance_to(SeDomain::kSigning, 3U).error() ==
               Error::kRollback);
    PQFW_CHECK(se.rollback_latched());
    PQFW_CHECK(se.counter_advance_to(SeDomain::kSigning, 6U).error() ==
               Error::kFaultLatched);
  }
  // SE behind the OTP floor is a rollback, not a lower counter.
  {
    pqfw::bsp::SePersistentStore store;
    TestHmac hmac;
    pqfw::bsp::SecureElementSim se(store, hmac);
    std::array<u8, 32> device_key{};
    fill_key(device_key, 0x40U);
    PQFW_CHECK(se
                   .provision_device_key(
                       ConstByteSpan(device_key.data(), device_key.size()))
                   .is_ok());
    authenticate(se, hmac, ConstByteSpan(device_key.data(), device_key.size()));
    PQFW_CHECK(se.set_otp_floor(SeDomain::kAttestation, 7U).is_ok());
    PQFW_CHECK(se.counter_read(SeDomain::kAttestation).error() ==
               Error::kIntegrityFailed);
    PQFW_CHECK(se.rollback_latched());
    PQFW_CHECK(se.set_otp_floor(SeDomain::kAttestation, 3U).error() ==
               Error::kRollback);  // the OTP floor is one-way
  }
  // Domain isolation: advancing one domain does not move another.
  {
    pqfw::bsp::SePersistentStore store;
    TestHmac hmac;
    pqfw::bsp::SecureElementSim se(store, hmac);
    std::array<u8, 32> device_key{};
    fill_key(device_key, 0x50U);
    PQFW_CHECK(se
                   .provision_device_key(
                       ConstByteSpan(device_key.data(), device_key.size()))
                   .is_ok());
    authenticate(se, hmac, ConstByteSpan(device_key.data(), device_key.size()));
    PQFW_CHECK(se.counter_advance_to(SeDomain::kRecovery, 9U).is_ok());
    PQFW_CHECK(se.counter_read(SeDomain::kBoot).value() == 0U);
    PQFW_CHECK(se.counter_read(SeDomain::kSigning).value() == 0U);
    PQFW_CHECK(se.counter_read(SeDomain::kRecovery).value() == 9U);
    // The persistent store survives a "reboot" of the object.
    pqfw::bsp::SecureElementSim rebooted(store, hmac);
    PQFW_CHECK(rebooted.counter_read(SeDomain::kRecovery).error() ==
               Error::kPolicyDenied);  // no session after reset
  }
  // Journal/key record floor vs the SE domain counter.
  {
    pqfw::bsp::SePersistentStore store;
    TestHmac hmac;
    pqfw::bsp::SecureElementSim se(store, hmac);
    std::array<u8, 32> device_key{};
    fill_key(device_key, 0x60U);
    PQFW_CHECK(se
                   .provision_device_key(
                       ConstByteSpan(device_key.data(), device_key.size()))
                   .is_ok());
    authenticate(se, hmac, ConstByteSpan(device_key.data(), device_key.size()));
    PQFW_CHECK(se.counter_advance_to(SeDomain::kSigning, 3U).is_ok());
    const DomainBindingRecord ahead{static_cast<u32>(SeDomain::kSigning), 5U};
    PQFW_CHECK(check_domain_binding(ahead, se).error() ==
               Error::kIntegrityFailed);
    const DomainBindingRecord matching{static_cast<u32>(SeDomain::kSigning), 3U};
    PQFW_CHECK(check_domain_binding(matching, se).is_ok());
    const DomainBindingRecord invalid{9U, 0U};
    PQFW_CHECK(check_domain_binding(invalid, se).error() ==
               Error::kInvalidArgument);
  }
}

void test_provisioning_happy_path() {
  Fixture fixture;
  const Result<ProvisioningExport> exported = fixture.provisioning.provision(
      fixture.config());
  PQFW_CHECK(exported.is_ok());
  if (exported.is_ok()) {
    PQFW_CHECK(exported.value().attestation_height == 10U);
    // Only a public digest is exported - no handle and no zero digest.
    bool any = false;
    for (usize index = 0U; index < exported.value().public_digest.size();
         ++index) {
      any = any || exported.value().public_digest[index] != 0U;
    }
    PQFW_CHECK(any);
  }
  PQFW_CHECK(fixture.map.provisioning_complete().value());
  PQFW_CHECK(fixture.lifecycle.state().value() ==
             DeviceLifecycleState::kProvisioned);
  PQFW_CHECK(fixture.vault.live_slots() >= 2U);
  // De-provisioning is refused: OTP is one-way.
  PQFW_CHECK(fixture.provisioning.deprovision().error() == Error::kPolicyDenied);
  // A second provisioning pass is refused once complete.
  PQFW_CHECK(fixture.provisioning.provision(fixture.config()).error() ==
             Error::kInvalidState);
}

void test_provisioning_power_loss() {
  // Power loss before every step: the re-run must resume to a complete,
  // consistent state (or report already-complete), never half-provisioned.
  constexpr u32 kSteps = static_cast<u32>(pqfw::boot::ProvisioningStep::kCount);
  for (u32 point = 0U; point <= kSteps; ++point) {
    Fixture fixture;
    fixture.provisioning.set_crash_after(point);
    const Result<ProvisioningExport> first =
        fixture.provisioning.provision(fixture.config());
    const bool crashed = first.error() == Error::kTimeout && first.is_err();
    if (crashed) {
      // The RAM vault is lost with the power; model that.
      fixture.vault.zeroize_all();
      fixture.provisioning.set_crash_after(0xFFFFFFFFU);
      const Result<ProvisioningExport> second =
          fixture.provisioning.provision(fixture.config());
      PQFW_CHECK(second.is_ok());
      PQFW_CHECK(fixture.map.provisioning_complete().value());
      PQFW_CHECK(fixture.lifecycle.state().value() ==
                 DeviceLifecycleState::kProvisioned);
    } else {
      PQFW_CHECK(first.is_ok());
      PQFW_CHECK(fixture.map.provisioning_complete().value());
      PQFW_CHECK(fixture.provisioning.provision(fixture.config()).error() ==
                 Error::kInvalidState);
    }
  }
}

void test_provisioning_puf_threshold() {
  // Above the reconstruction threshold the PUF fails closed. After B failed
  // boots the one-way OTP fallback is required; with no OTP root it refuses.
  Fixture fixture;
  for (u32 boot = 0U; boot < 3U; ++boot) {
    const Result<ProvisioningExport> attempt =
        fixture.provisioning.provision(fixture.config(700U, false));
    PQFW_CHECK(attempt.is_err());
    PQFW_CHECK(!fixture.map.provisioning_complete().value());
  }
  PQFW_CHECK(fixture.puf.fallback_required());
  // Nothing was left in the vault after the failures.
  PQFW_CHECK(fixture.vault.live_slots() == 0U);
  PQFW_CHECK(fixture.keys.active_count() == 0U);
}

void test_provisioning_otp_fallback() {
  // The OTP fallback root is burned at manufacture; when the PUF becomes
  // unstable the one-way switch uses it and latches the decision in OTP.
  Fixture fixture;
  const u32 fallback_base = OtpMap::region_base(OtpMap::Region::kRootHelper) +
                            Provisioning::kFallbackRootIndex;
  for (u32 index = 0U; index < 8U; ++index) {
    PQFW_CHECK(fixture.otp
                   .burn_word(fallback_base + index, 0x01020304U + index)
                   .is_ok());
  }
  Result<ProvisioningExport> attempt = fixture.provisioning.provision(
      fixture.config(700U, true));
  for (u32 boot = 0U; boot < 2U && attempt.is_err(); ++boot) {
    attempt = fixture.provisioning.provision(fixture.config(700U, true));
  }
  PQFW_CHECK(attempt.is_ok());
  PQFW_CHECK(fixture.puf.fallback_required());
  // Both the PUF and the OTP-fallback source bits are recorded.
  PQFW_CHECK(fixture.map
                 .read(OtpMap::Region::kRootHelper,
                       Provisioning::kRootSourceIndex)
                 .value() == 3U);
  PQFW_CHECK(fixture.map.provisioning_complete().value());
}

void test_provisioning_lifecycle_gate() {
  Fixture fixture;
  PQFW_CHECK(fixture.lifecycle.initialize().is_ok());
  PQFW_CHECK(fixture.lifecycle
                 .advance_to(DeviceLifecycleState::kProvisioned)
                 .is_ok());
  PQFW_CHECK(fixture.lifecycle.lock_debug().is_ok());
  PQFW_CHECK(fixture.lifecycle
                 .advance_to(DeviceLifecycleState::kOperational)
                 .is_ok());
  PQFW_CHECK(fixture.provisioning.provision(fixture.config()).error() ==
             Error::kPolicyDenied);
}

}  // namespace

void test_provisioning() {
  test_otp_map();
  test_hkdf_labels();
  test_secure_element();
  test_provisioning_happy_path();
  test_provisioning_power_loss();
  test_provisioning_puf_threshold();
  test_provisioning_otp_fallback();
  test_provisioning_lifecycle_gate();
}
