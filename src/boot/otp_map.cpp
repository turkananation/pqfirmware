#include "pqfw/boot/otp_map.hpp"

namespace pqfw {
namespace boot {

OtpMap::OtpMap(hal::IOtp& otp, u32 word_base) noexcept
    : otp_(otp), word_base_(word_base), initialized_(false) {}

Result<void> OtpMap::initialize() noexcept {
  if (otp_.word_count() < word_base_ + kTotalWords) {
    return Error::kOutOfRange;
  }
  initialized_ = true;
  return {};
}

Result<u32> OtpMap::read_word(u32 relative) const noexcept {
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  if (relative >= kTotalWords) {
    return Error::kOutOfRange;
  }
  return otp_.read_word(word_base_ + relative);
}

Result<void> OtpMap::burn_bit(u32 relative, u32 bit) noexcept {
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  if (relative >= kTotalWords || bit >= 32U) {
    return Error::kOutOfRange;
  }
  const Result<u32> current = otp_.read_word(word_base_ + relative);
  if (current.is_err()) {
    return current.error();
  }
  const u32 mask = 1U << bit;
  if ((current.value() & mask) != 0U) {
    return Error::kInvalidState;  // already burned: one-way
  }
  return otp_.burn_word(word_base_ + relative, mask);
}

Result<void> OtpMap::claim(Region region) noexcept {
  const u32 bit = static_cast<u32>(region);
  if (bit >= kRegionCount) {
    return Error::kInvalidArgument;
  }
  return burn_bit(kClaimWord, bit);
}

Result<void> OtpMap::enable(Region region) noexcept {
  const u32 bit = static_cast<u32>(region);
  if (bit >= kRegionCount) {
    return Error::kInvalidArgument;
  }
  const Result<u32> claims = read_word(kClaimWord);
  if (claims.is_err()) {
    return claims.error();
  }
  if ((claims.value() & (1U << bit)) == 0U) {
    return Error::kInvalidState;  // enable without claim
  }
  return burn_bit(kEnableWord, bit);
}

Result<bool> OtpMap::is_claimed(Region region) const noexcept {
  const u32 bit = static_cast<u32>(region);
  if (bit >= kRegionCount) {
    return Error::kInvalidArgument;
  }
  const Result<u32> claims = read_word(kClaimWord);
  if (claims.is_err()) {
    return claims.error();
  }
  return (claims.value() & (1U << bit)) != 0U;
}

Result<bool> OtpMap::is_enabled(Region region) const noexcept {
  const u32 bit = static_cast<u32>(region);
  if (bit >= kRegionCount) {
    return Error::kInvalidArgument;
  }
  const Result<u32> enables = read_word(kEnableWord);
  if (enables.is_err()) {
    return enables.error();
  }
  return (enables.value() & (1U << bit)) != 0U;
}

Result<u32> OtpMap::read(Region region, u32 index) const noexcept {
  if (static_cast<u32>(region) >= kRegionCount) {
    return Error::kInvalidArgument;
  }
  if (index >= region_words(region)) {
    return Error::kOutOfRange;
  }
  const Result<bool> claimed = is_claimed(region);
  if (claimed.is_err()) {
    return claimed.error();
  }
  if (!claimed.value()) {
    return Error::kPolicyDenied;
  }
  return read_word(region_base(region) + index);
}

Result<void> OtpMap::write(Region region, u32 index, u32 value) noexcept {
  if (static_cast<u32>(region) >= kRegionCount) {
    return Error::kInvalidArgument;
  }
  if (index >= region_words(region)) {
    return Error::kOutOfRange;
  }
  const Result<bool> enabled = is_enabled(region);
  if (enabled.is_err()) {
    return enabled.error();
  }
  if (!enabled.value()) {
    return Error::kPolicyDenied;
  }
  const u32 absolute = word_base_ + region_base(region) + index;
  const Result<u32> current = otp_.read_word(absolute);
  if (current.is_err()) {
    return current.error();
  }
  if ((value & current.value()) != current.value()) {
    return Error::kInvalidArgument;  // OTP bits never clear
  }
  return otp_.burn_word(absolute, value);
}

Result<void> OtpMap::mark_provisioning_complete() noexcept {
  return burn_bit(kEnableWord, kProvisioningCompleteBit);
}

Result<bool> OtpMap::provisioning_complete() const noexcept {
  const Result<u32> enables = read_word(kEnableWord);
  if (enables.is_err()) {
    return enables.error();
  }
  return (enables.value() & (1U << kProvisioningCompleteBit)) != 0U;
}

}  // namespace boot
}  // namespace pqfw
