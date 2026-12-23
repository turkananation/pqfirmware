#include "common/mmio_otp.hpp"

namespace pqfw {
namespace bsp {

MmioOtp::MmioOtp(hal::IMmio& mmio, u32 base_offset, u32 words) noexcept
    : mmio_(mmio), base_offset_(base_offset), words_(words), locked_(false) {}

Result<u32> MmioOtp::read_word(u32 index) const noexcept {
  if (index >= words_) {
    return Error::kOutOfRange;
  }
  return mmio_.read32(base_offset_ + index * 4U);
}

Result<void> MmioOtp::burn_word(u32 index, u32 value) noexcept {
  if (index >= words_) {
    return Error::kOutOfRange;
  }
  if (locked_) {
    return Error::kInvalidState;
  }
  const Result<u32> current = mmio_.read32(base_offset_ + index * 4U);
  if (current.is_err()) {
    return current.error();
  }
  if ((value & current.value()) != current.value()) {
    return Error::kInvalidArgument;  // OTP bits never clear
  }
  return mmio_.write32(base_offset_ + index * 4U, current.value() | value);
}

}  // namespace bsp
}  // namespace pqfw
