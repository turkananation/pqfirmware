#include "pqfw/boot/provisioning.hpp"

#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace boot {

namespace {

constexpr u8 kPublicLabel[] = {'P', 'Q', 'F', 'W', '/', 'p', 'u', 'b',
                               'l', 'i', 'c', '/', 'a', 't', 't'};

}  // namespace

Result<void> check_domain_binding(const DomainBindingRecord& record,
                                  hal::ISecureElement& se) noexcept {
  if (!hal::is_valid_se_domain(record.domain)) {
    return Error::kInvalidArgument;
  }
  const Result<u32> counter =
      se.counter_read(static_cast<hal::SeDomain>(record.domain));
  if (counter.is_err()) {
    return counter.error();
  }
  if (counter.value() < record.recorded_floor) {
    // The SE counter is below the floor recorded with the journal/key: the
    // SE was rolled back. Latch, never accept the lower value.
    return Error::kIntegrityFailed;
  }
  return {};
}

Provisioning::Provisioning(hal::IPuf& puf, hal::IOtp& otp, OtpMap& map,
                           crypto::KeyVault& vault, crypto::IHmacSha256& hmac,
                           IProvisioningHash& hash,
                           DeviceLifecycle& lifecycle) noexcept
    : puf_(puf), otp_(otp), map_(map), vault_(vault), hmac_(hmac), hash_(hash),
      lifecycle_(lifecycle), created_handles_{}, created_count_(0U), helper_{},
      helper_length_(0U), root_{}, kek_{}, export_{}, steps_(0U),
      crash_after_(0xFFFFFFFFU), fallback_(false), fallback_allowed_(false) {}

Result<void> Provisioning::gate(ProvisioningStep step) noexcept {
  if (steps_ == crash_after_) {
    return Error::kTimeout;  // simulated power loss before this step
  }
  if (steps_ != static_cast<u32>(step)) {
    return Error::kInvalidState;
  }
  return {};
}

Result<void> Provisioning::ensure_region(OtpMap::Region region) noexcept {
  const Result<bool> claimed = map_.is_claimed(region);
  if (claimed.is_err()) {
    return claimed.error();
  }
  if (!claimed.value()) {
    const Result<void> burn = map_.claim(region);
    if (burn.is_err()) {
      return burn.error();
    }
  }
  const Result<bool> enabled = map_.is_enabled(region);
  if (enabled.is_err()) {
    return enabled.error();
  }
  if (!enabled.value()) {
    return map_.enable(region);
  }
  return {};
}

Result<void> Provisioning::load_or_make_helper() noexcept {
  // An unclaimed region reads as "no helper data" rather than a policy error.
  const Result<bool> claimed =
      map_.is_claimed(OtpMap::Region::kRootHelper);
  if (claimed.is_err()) {
    return claimed.error();
  }
  u32 stored_length = 0U;
  if (claimed.value()) {
    const Result<u32> length_word =
        map_.read(OtpMap::Region::kRootHelper, kHelperLengthIndex);
    if (length_word.is_err()) {
      return length_word.error();
    }
    stored_length = length_word.value();
  }
  if (stored_length == 0U) {
    const Result<void> region =
        ensure_region(OtpMap::Region::kRootHelper);
    if (region.is_err()) {
      return region.error();
    }
    const Result<u32> enrolled = puf_.enroll(
        ByteSpan(helper_.data(), kMaxHelperBytes));
    if (enrolled.is_err()) {
      return enrolled.error();
    }
    helper_length_ = enrolled.value();
    if (helper_length_ > kMaxHelperBytes) {
      return Error::kInternal;
    }
    const u32 words = (helper_length_ + 3U) / 4U;
    for (u32 index = 0U; index < words; ++index) {
      u32 word = 0U;
      for (u32 lane = 0U; lane < 4U; ++lane) {
        const u32 position = index * 4U + lane;
        if (position < helper_length_) {
          word |= static_cast<u32>(helper_[position]) << (lane * 8U);
        }
      }
      const Result<void> written =
          map_.write(OtpMap::Region::kRootHelper, index, word);
      if (written.is_err()) {
        return written.error();
      }
    }
    const Result<void> length_written = map_.write(
        OtpMap::Region::kRootHelper, kHelperLengthIndex, helper_length_);
    if (length_written.is_err()) {
      return length_written.error();
    }
    return map_.write(OtpMap::Region::kRootHelper, kRootSourceIndex,
                      kSourcePuf);
  }

  helper_length_ = stored_length;
  if (helper_length_ == 0U || helper_length_ > kMaxHelperBytes) {
    return Error::kIntegrityFailed;
  }
  const u32 words = (helper_length_ + 3U) / 4U;
  for (u32 index = 0U; index < words; ++index) {
    const Result<u32> word =
        map_.read(OtpMap::Region::kRootHelper, index);
    if (word.is_err()) {
      return word.error();
    }
    for (u32 lane = 0U; lane < 4U; ++lane) {
      const u32 position = index * 4U + lane;
      if (position < helper_length_) {
        helper_[position] = static_cast<u8>((word.value() >> (lane * 8U)) & 0xFFU);
      }
    }
  }
  return {};
}

Result<void> Provisioning::reproduce_root() noexcept {
  const Result<u32> source =
      map_.read(OtpMap::Region::kRootHelper, kRootSourceIndex);
  if (source.is_err()) {
    return source.error();
  }
  if ((source.value() & kSourceOtpFallback) != 0U) {
    fallback_ = true;  // one-way: once switched, the PUF is never used again
    if (!fallback_allowed_) {
      return Error::kPolicyDenied;
    }
  }
  if (!fallback_) {
    puf_.begin_boot();
    const Result<void> reproduced = puf_.reproduce(
        ConstByteSpan(helper_.data(), helper_length_),
        ByteSpan(root_.data(), root_.size()));
    if (reproduced.is_ok()) {
      return {};
    }
    if (!puf_.fallback_required() || !fallback_allowed_) {
      return reproduced.error();
    }
    fallback_ = true;
  }
  // OTP root fallback: the root was burned by provisioning.
  for (u32 index = 0U; index < root_.size() / 4U; ++index) {
    const Result<u32> word = map_.read(OtpMap::Region::kRootHelper,
                                      kFallbackRootIndex + index);
    if (word.is_err()) {
      return word.error();
    }
    for (u32 lane = 0U; lane < 4U; ++lane) {
      root_[index * 4U + lane] =
          static_cast<u8>((word.value() >> (lane * 8U)) & 0xFFU);
    }
  }
  for (u32 index = 0U; index < root_.size(); ++index) {
    if (root_[index] != 0U) {
      // Latch the one-way switch in OTP. The bit is ORed with the existing
      // PUF marker: OTP bits never clear.
      return map_.write(OtpMap::Region::kRootHelper, kRootSourceIndex,
                        source.value() | kSourceOtpFallback);
    }
  }
  return Error::kNotInitialized;  // no OTP root burned
}

Result<void> Provisioning::zeroize_attempt() noexcept {
  for (u32 index = 0U; index < created_count_; ++index) {
    static_cast<void>(vault_.release(created_handles_[index]));
  }
  created_count_ = 0U;
  secure_zeroize_bytes(root_.data(), root_.size());
  secure_zeroize_bytes(kek_.data(), kek_.size());
  return {};
}

Result<ProvisioningExport> Provisioning::provision(
    const ProvisioningConfig& config) noexcept {
  if (config.attestation_height == 0U || config.attestation_height > 25U) {
    return Error::kInvalidArgument;
  }
  steps_ = 0U;
  created_count_ = 0U;
  fallback_ = false;
  fallback_allowed_ = config.allow_otp_fallback;
  export_ = ProvisioningExport{};

  const Result<void> map_ready = map_.initialize();
  if (map_ready.is_err()) {
    return map_ready.error();
  }
  const Result<void> lifecycle_ready = lifecycle_.initialize();
  if (lifecycle_ready.is_err()) {
    return lifecycle_ready.error();
  }
  if (lifecycle_.poisoned()) {
    return Error::kIntegrityFailed;
  }
  const Result<DeviceLifecycleState> state = lifecycle_.state();
  if (state.is_err()) {
    return state.error();
  }
  if (state.value() == DeviceLifecycleState::kOperational ||
      state.value() == DeviceLifecycleState::kRma ||
      state.value() == DeviceLifecycleState::kEndOfLife) {
    return Error::kPolicyDenied;  // provisioning is gated before Operational
  }
  const Result<bool> complete = map_.provisioning_complete();
  if (complete.is_err()) {
    return complete.error();
  }
  if (complete.value() && state.value() == DeviceLifecycleState::kProvisioned) {
    return Error::kInvalidState;  // already provisioned
  }

  const Result<void> puf_config = puf_.configure(config.puf);
  if (puf_config.is_err()) {
    return puf_config.error();
  }

  Result<void> step = gate(ProvisioningStep::kPufEnroll);
  if (step.is_ok()) {
    step = load_or_make_helper();
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kPufReproduce);
  if (step.is_ok()) {
    step = reproduce_root();
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kKekDerive);
  if (step.is_ok()) {
    step = crypto::hkdf_sha256(
        hmac_, ConstByteSpan(), ConstByteSpan(root_.data(), root_.size()),
        "kek", ByteSpan(kek_.data(), kek_.size()));
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kJournalKey);
  if (step.is_ok()) {
    std::array<u8, kDerivedBytes> journal_key{};
    step = crypto::hkdf_sha256(
        hmac_, ConstByteSpan(), ConstByteSpan(kek_.data(), kek_.size()),
        "journal-mac", ByteSpan(journal_key.data(), journal_key.size()));
    if (step.is_ok()) {
      const Result<u32> handle =
          vault_.store(crypto::KeyKind::kJournalMac,
                       ConstByteSpan(journal_key.data(), journal_key.size()));
      if (handle.is_err()) {
        step = handle.error();
      } else {
        created_handles_[created_count_] = handle.value();
        ++created_count_;
      }
    }
    secure_zeroize_bytes(journal_key.data(), journal_key.size());
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kAttestationKey);
  if (step.is_ok()) {
    std::array<u8, kDerivedBytes> attestation_key{};
    step = crypto::hkdf_sha256(
        hmac_, ConstByteSpan(), ConstByteSpan(kek_.data(), kek_.size()),
        "attestation", ByteSpan(attestation_key.data(), attestation_key.size()));
    if (step.is_ok()) {
      const Result<u32> handle =
          vault_.store(crypto::KeyKind::kAttestation,
                       ConstByteSpan(attestation_key.data(), attestation_key.size()));
      if (handle.is_err()) {
        step = handle.error();
      } else {
        created_handles_[created_count_] = handle.value();
        ++created_count_;
      }
    }
    if (step.is_ok()) {
      // Public export: digest of the attestation seed and a fixed label.
      // This models a public-key export; only the digest leaves.
      std::array<u8, kDerivedBytes + sizeof(kPublicLabel)> material{};
      for (usize index = 0U; index < attestation_key.size(); ++index) {
        material[index] = attestation_key[index];
      }
      for (usize index = 0U; index < sizeof(kPublicLabel); ++index) {
        material[attestation_key.size() + index] = kPublicLabel[index];
      }
      step = hash_.hash32(
          ConstByteSpan(material.data(), material.size()),
          ByteSpan(export_.public_digest.data(), export_.public_digest.size()));
      secure_zeroize_bytes(material.data(), material.size());
    }
    secure_zeroize_bytes(attestation_key.data(), attestation_key.size());
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kPublicExport);
  if (step.is_ok()) {
    export_.attestation_height = config.attestation_height;
    const Result<void> pool = ensure_region(OtpMap::Region::kReservedPool);
    if (pool.is_err()) {
      step = pool.error();
    } else {
      step = map_.write(OtpMap::Region::kReservedPool, 0U,
                        config.attestation_height);
    }
    u32 maximum = 0U;
    for (u32 domain = 0U; domain < OtpMap::kDomainEntries && step.is_ok();
         ++domain) {
      const Result<void> region =
          ensure_region(OtpMap::domain_region(domain));
      if (region.is_err()) {
        step = region.error();
        break;
      }
      const Result<u32> floor =
          map_.read(OtpMap::domain_region(domain), 0U);
      if (floor.is_err()) {
        step = floor.error();
      } else if (floor.value() > maximum) {
        maximum = floor.value();
      }
    }
    export_.domain_floor_max = maximum;
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kMarkComplete);
  if (step.is_ok()) {
    const Result<bool> done = map_.provisioning_complete();
    if (done.is_err()) {
      step = done.error();
    } else if (!done.value()) {
      step = map_.mark_provisioning_complete();
    }
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  step = gate(ProvisioningStep::kLifecycleAdvance);
  if (step.is_ok()) {
    const Result<DeviceLifecycleState> current = lifecycle_.state();
    if (current.is_err()) {
      step = current.error();
    } else if (current.value() < DeviceLifecycleState::kProvisioned) {
      step = lifecycle_.advance_to(DeviceLifecycleState::kProvisioned);
    }
  }
  if (step.is_err()) {
    static_cast<void>(zeroize_attempt());
    return step.error();
  }
  ++steps_;

  // The root and KEK have served their purpose; only the vault retains keys.
  secure_zeroize_bytes(root_.data(), root_.size());
  secure_zeroize_bytes(kek_.data(), kek_.size());
  return export_;
}

}  // namespace boot
}  // namespace pqfw
