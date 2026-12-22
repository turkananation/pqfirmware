#ifndef PQFW_BOOT_ANTI_ROLLBACK_HPP
#define PQFW_BOOT_ANTI_ROLLBACK_HPP

// Anti-rollback counter over the one-way OTP array.
//
// OTP bits can only go 0 -> 1, so a plain binary counter cannot be updated in
// place (burning 4 over 3 would read 7). The counter is therefore stored in
// thermometer code: value N is the low N bits set, and decoding is popcount.
// Any non-thermometer word is rejected as damaged.
//
// The in-RAM copy is redundant (value + complement) and is re-read from OTP
// before every commit. A torn or mismatched burn permanently poisons the
// instance: it can only be recovered by zeroize plus reset.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace boot {

class AntiRollback {
 public:
  // 32-bit thermometer word; value 32 would need all bits and is reserved.
  static constexpr u32 kMaxCounterValue = 31U;

  AntiRollback(hal::IOtp& otp, u32 counter_index) noexcept;

  AntiRollback(const AntiRollback&) = delete;
  AntiRollback& operator=(const AntiRollback&) = delete;
  AntiRollback(AntiRollback&&) = delete;
  AntiRollback& operator=(AntiRollback&&) = delete;
  ~AntiRollback() = default;

  [[nodiscard]] static constexpr u32 encode_counter(u32 value) noexcept {
    return low_mask32(value);
  }
  [[nodiscard]] static constexpr u32 decode_counter(u32 word) noexcept {
    return popcount32(word);
  }
  // A valid thermometer word has exactly its low `popcount` bits set.
  [[nodiscard]] static constexpr bool is_valid_counter_word(u32 word) noexcept {
    const u32 decoded = decode_counter(word);
    return decoded <= kMaxCounterValue && word == encode_counter(decoded);
  }

  // Loads and cross-checks the OTP counter.
  [[nodiscard]] Result<void> initialize() noexcept;

  // Current committed SVN, or an error when the redundant copy disagrees.
  [[nodiscard]] Result<u32> current() const noexcept;

  // Accepts when image_svn >= current.
  [[nodiscard]] Result<void> check(u32 image_svn) const noexcept;

  // Burns image_svn into OTP when it is greater than the current value and
  // verifies the read-back. Burning is one-way; a mismatch poisons the
  // instance.
  [[nodiscard]] Result<void> commit(u32 image_svn) noexcept;

  [[nodiscard]] bool is_poisoned() const noexcept { return poisoned_; }

 private:
  hal::IOtp& otp_;
  u32 counter_index_;
  u32 current_;
  u32 current_inverted_;
  bool initialized_;
  bool poisoned_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_ANTI_ROLLBACK_HPP
