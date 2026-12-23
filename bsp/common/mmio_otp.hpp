#ifndef PQFW_BSP_COMMON_MMIO_OTP_HPP
#define PQFW_BSP_COMMON_MMIO_OTP_HPP

// hal::IOtp over an MMIO window (the pqforge_hal OTP array).
//
// On RV32 qemu there is no PQForge device, so this adapter is host-tested over
// the SimMmio model; it is the same register contract a real SoC would expose.
// One-way semantics are enforced here and by the window model: a burn is an
// OR and a request that would clear a bit is refused.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_mmio.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace bsp {

class MmioOtp final : public hal::IOtp {
 public:
  MmioOtp(hal::IMmio& mmio, u32 base_offset, u32 words) noexcept;

  [[nodiscard]] Result<u32> read_word(u32 index) const noexcept override;
  [[nodiscard]] Result<void> burn_word(u32 index, u32 value) noexcept override;
  [[nodiscard]] u32 word_count() const noexcept override { return words_; }
  [[nodiscard]] bool is_locked() const noexcept override { return locked_; }

  void set_locked(bool locked) noexcept { locked_ = locked; }

 private:
  hal::IMmio& mmio_;
  u32 base_offset_;
  u32 words_;
  bool locked_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_COMMON_MMIO_OTP_HPP
