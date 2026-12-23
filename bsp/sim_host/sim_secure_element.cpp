#include "sim_host/sim_secure_element.hpp"

#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace bsp {

namespace {

constexpr u8 kHostTag[] = {'P', 'Q', 'F', 'W', '/', 'S', 'E', '/',
                           'v', '1', '/', 'h', 'o', 's', 't'};

constexpr u8 kDeviceTag[] = {'P', 'Q', 'F', 'W', '/', 'S', 'E', '/',
                             'v', '1', '/', 'd', 'e', 'v'};

Result<void> tagged_mac(hal::ISeMac& hmac, ConstByteSpan device_key,
                        const u8* tag, usize tag_length, ConstByteSpan first,
                        ConstByteSpan second, ByteSpan out) noexcept {
  std::array<u8, 64U + 16U + 16U> message{};
  usize length = 0U;
  for (usize index = 0U; index < tag_length; ++index) {
    message[length] = tag[index];
    ++length;
  }
  for (usize index = 0U; index < first.size() && length < message.size();
       ++index) {
    message[length] = first[index];
    ++length;
  }
  for (usize index = 0U; index < second.size() && length < message.size();
       ++index) {
    message[length] = second[index];
    ++length;
  }
  const Result<void> computed = hmac.compute(
      device_key, ConstByteSpan(message.data(), length), out);
  secure_zeroize_bytes(message.data(), message.size());
  return computed;
}

}  // namespace

Result<void> se_host_mac(hal::ISeMac& hmac, ConstByteSpan device_key,
                         ConstByteSpan host_nonce, ConstByteSpan se_nonce,
                         ByteSpan out) noexcept {
  return tagged_mac(hmac, device_key, kHostTag, sizeof(kHostTag), host_nonce,
                    se_nonce, out);
}

Result<void> se_device_mac(hal::ISeMac& hmac, ConstByteSpan device_key,
                           ConstByteSpan se_nonce, ConstByteSpan host_nonce,
                           ByteSpan out) noexcept {
  return tagged_mac(hmac, device_key, kDeviceTag, sizeof(kDeviceTag), se_nonce,
                    host_nonce, out);
}

SecureElementSim::SecureElementSim(SePersistentStore& store,
                                   hal::ISeMac& hmac) noexcept
    : store_(store), hmac_(hmac), device_key_{}, host_nonce_{}, se_nonce_{},
      key_provisioned_(false), authenticated_(false) {}

u64 SecureElementSim::next_nonce(u64& state) const noexcept {
  state += 0x9E3779B97F4A7C15ULL;
  u64 value = state;
  value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
  return value ^ (value >> 31U);
}

Result<void> SecureElementSim::provision_device_key(ConstByteSpan key) noexcept {
  if (key_provisioned_) {
    return Error::kInvalidState;
  }
  if (key.size() != kDeviceKeyBytes) {
    return Error::kInvalidLength;
  }
  for (usize index = 0U; index < device_key_.size(); ++index) {
    device_key_[index] = key[index];
  }
  key_provisioned_ = true;
  return {};
}

Result<void> SecureElementSim::auth_init(ConstByteSpan host_nonce,
                                         ByteSpan se_nonce_out) noexcept {
  if (!key_provisioned_) {
    return Error::kNotInitialized;
  }
  if (host_nonce.size() != kNonceBytes || se_nonce_out.size() < kNonceBytes) {
    return Error::kInvalidLength;
  }
  authenticated_ = false;
  for (usize index = 0U; index < kNonceBytes; ++index) {
    host_nonce_[index] = host_nonce[index];
  }
  const u64 nonce = next_nonce(store_.nonce_state);
  for (usize index = 0U; index < kNonceBytes; ++index) {
    se_nonce_[index] = static_cast<u8>((nonce >> ((index % 8U) * 8U)) & 0xFFU);
    se_nonce_out[index] = se_nonce_[index];
  }
  return {};
}

Result<void> SecureElementSim::auth_finish(ConstByteSpan host_mac,
                                           ByteSpan se_mac_out) noexcept {
  if (!key_provisioned_) {
    return Error::kNotInitialized;
  }
  if (host_mac.size() != kMacBytes || se_mac_out.size() < kMacBytes) {
    return Error::kInvalidLength;
  }
  std::array<u8, kMacBytes> expected{};
  const ConstByteSpan key(device_key_.data(), device_key_.size());
  const Result<void> computed = se_host_mac(
      hmac_, key, ConstByteSpan(host_nonce_.data(), host_nonce_.size()),
      ConstByteSpan(se_nonce_.data(), se_nonce_.size()),
      ByteSpan(expected.data(), expected.size()));
  if (computed.is_err()) {
    return computed.error();
  }
  u32 difference = 0U;
  for (usize index = 0U; index < expected.size(); ++index) {
    difference |= static_cast<u32>(expected[index] ^ host_mac[index]);
  }
  secure_zeroize_bytes(expected.data(), expected.size());
  if (difference != 0U) {
    ++store_.auth_failures;
    authenticated_ = false;
    return Error::kAuthenticationFailed;
  }
  const Result<void> device = se_device_mac(
      hmac_, key, ConstByteSpan(se_nonce_.data(), se_nonce_.size()),
      ConstByteSpan(host_nonce_.data(), host_nonce_.size()), se_mac_out);
  if (device.is_err()) {
    return device.error();
  }
  authenticated_ = true;
  return {};
}

Result<u32> SecureElementSim::counter_read(hal::SeDomain domain) noexcept {
  if (!authenticated_) {
    return Error::kPolicyDenied;
  }
  const u32 index = static_cast<u32>(domain);
  if (!hal::is_valid_se_domain(index)) {
    return Error::kInvalidArgument;
  }
  if (store_.counters[index] < store_.otp_floors[index]) {
    // The SE is behind the OTP floor: a rollback, latched.
    store_.rollback_latched = true;
    return Error::kIntegrityFailed;
  }
  return store_.counters[index];
}

Result<u32> SecureElementSim::counter_advance_to(hal::SeDomain domain,
                                                 u32 target) noexcept {
  if (!authenticated_) {
    return Error::kPolicyDenied;
  }
  const u32 index = static_cast<u32>(domain);
  if (!hal::is_valid_se_domain(index)) {
    return Error::kInvalidArgument;
  }
  if (store_.rollback_latched) {
    return Error::kFaultLatched;
  }
  if (store_.counters[index] < store_.otp_floors[index]) {
    store_.rollback_latched = true;
    return Error::kIntegrityFailed;
  }
  if (target < store_.counters[index]) {
    // Monotonic: never decrement; a rollback request latches.
    store_.rollback_latched = true;
    return Error::kRollback;
  }
  store_.counters[index] = target;
  return target;
}

Result<void> SecureElementSim::set_otp_floor(hal::SeDomain domain,
                                             u32 floor) noexcept {
  const u32 index = static_cast<u32>(domain);
  if (!hal::is_valid_se_domain(index)) {
    return Error::kInvalidArgument;
  }
  if (floor < store_.otp_floors[index]) {
    return Error::kRollback;  // the OTP floor is one-way
  }
  store_.otp_floors[index] = floor;
  return {};
}

}  // namespace bsp
}  // namespace pqfw
