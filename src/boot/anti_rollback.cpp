#include "pqfw/boot/anti_rollback.hpp"

namespace pqfw {
namespace boot {

AntiRollback::AntiRollback(hal::IOtp& otp, u32 counter_index) noexcept
    : otp_(otp), counter_index_(counter_index), current_(0U),
      current_inverted_(0xFFFFFFFFU), initialized_(false), poisoned_(false) {}

Result<void> AntiRollback::initialize() noexcept {
  poisoned_ = false;
  initialized_ = false;
  const Result<u32> read = otp_.read_word(counter_index_);
  if (read.is_err()) {
    return read.error();
  }
  const u32 word = read.value();
  if (!is_valid_counter_word(word)) {
    poisoned_ = true;
    return Error::kIntegrityFailed;
  }
  current_ = decode_counter(word);
  current_inverted_ = ~current_;
  initialized_ = true;
  return {};
}

Result<u32> AntiRollback::current() const noexcept {
  if (poisoned_) {
    return Error::kFaultLatched;
  }
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  if (current_inverted_ != ~current_) {
    return Error::kIntegrityFailed;
  }
  return current_;
}

Result<void> AntiRollback::check(u32 image_svn) const noexcept {
  const Result<u32> committed = current();
  if (committed.is_err()) {
    return committed.error();
  }
  if (image_svn < committed.value()) {
    return Error::kRollback;
  }
  return {};
}

Result<void> AntiRollback::commit(u32 image_svn) noexcept {
  if (image_svn > kMaxCounterValue) {
    return Error::kOverflow;
  }
  const Result<u32> committed = current();
  if (committed.is_err()) {
    return committed.error();
  }
  if (image_svn < committed.value()) {
    return Error::kRollback;
  }
  if (image_svn == committed.value()) {
    return {};  // nothing to burn
  }
  // Re-read the hardware before burning: the cached copy is never trusted
  // for a one-way operation.
  const Result<u32> hardware = otp_.read_word(counter_index_);
  if (hardware.is_err()) {
    poisoned_ = true;
    return hardware.error();
  }
  if (!is_valid_counter_word(hardware.value()) ||
      decode_counter(hardware.value()) != committed.value()) {
    poisoned_ = true;
    return Error::kIntegrityFailed;
  }
  const Result<void> burned =
      otp_.burn_word(counter_index_, encode_counter(image_svn));
  if (burned.is_err()) {
    poisoned_ = true;
    return burned.error();
  }
  const Result<u32> read_back = otp_.read_word(counter_index_);
  if (read_back.is_err()) {
    poisoned_ = true;
    return read_back.error();
  }
  if (!is_valid_counter_word(read_back.value()) ||
      decode_counter(read_back.value()) != image_svn) {
    poisoned_ = true;
    return Error::kIntegrityFailed;
  }
  current_ = image_svn;
  current_inverted_ = ~image_svn;
  return {};
}

}  // namespace boot
}  // namespace pqfw
