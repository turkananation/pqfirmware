#ifndef PQFW_BSP_SIM_HOST_SIM_OTP_HPP
#define PQFW_BSP_SIM_HOST_SIM_OTP_HPP

// Memory-backed one-way OTP/eFuse array for the host simulation.
// Bits may only be set; the test hook inject_torn_word deliberately violates
// that to simulate a damaged fuse array.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace bsp {

class SimOtp final : public hal::IOtp {
 public:
  static constexpr u32 kWords = 512U;

  SimOtp() noexcept : words_{}, locked_(false) {}

  [[nodiscard]] Result<u32> read_word(u32 index) const noexcept override {
    if (index >= kWords) {
      return Error::kOutOfRange;
    }
    return words_[index];
  }

  [[nodiscard]] Result<void> burn_word(u32 index, u32 value) noexcept override {
    if (index >= kWords) {
      return Error::kOutOfRange;
    }
    if (locked_) {
      return Error::kInvalidState;
    }
    // OR semantics: a bit can only go 0 -> 1.
    words_[index] = words_[index] | value;
    return {};
  }

  [[nodiscard]] u32 word_count() const noexcept override { return kWords; }
  [[nodiscard]] bool is_locked() const noexcept override { return locked_; }

  // Test controls.
  void lock() noexcept { locked_ = true; }
  void inject_torn_word(u32 index, u32 value) noexcept {
    if (index < kWords) {
      words_[index] = value;
    }
  }

 private:
  std::array<u32, kWords> words_;
  bool locked_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_OTP_HPP
