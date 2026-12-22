#ifndef PQFW_HAL_I_OTP_HPP
#define PQFW_HAL_I_OTP_HPP

// One-way OTP/eFuse contract.
//
// Bits may only change 0 -> 1. A burn request is a bitwise OR with the current
// value; an attempt to clear a bit is rejected, never silently ignored.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

class IOtp {
 public:
  IOtp() = default;
  IOtp(const IOtp&) = delete;
  IOtp& operator=(const IOtp&) = delete;
  IOtp(IOtp&&) = delete;
  IOtp& operator=(IOtp&&) = delete;

  [[nodiscard]] virtual Result<u32> read_word(u32 index) const noexcept = 0;
  [[nodiscard]] virtual Result<void> burn_word(u32 index, u32 value) noexcept = 0;
  [[nodiscard]] virtual u32 word_count() const noexcept = 0;
  [[nodiscard]] virtual bool is_locked() const noexcept = 0;

 protected:
  ~IOtp() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_OTP_HPP
