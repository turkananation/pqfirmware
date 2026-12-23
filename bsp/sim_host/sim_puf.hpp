#ifndef PQFW_BSP_SIM_HOST_SIM_PUF_HPP
#define PQFW_BSP_SIM_HOST_SIM_PUF_HPP

// SRAM-startup PUF model for the host simulation.
//
// This is a functional model, not a silicon model: the golden response is
// derived from a per-instance seed, the bit-error rate is a configured model
// input, and the helper data uses a repetition code. It has no aging,
// temperature, voltage or side-channel behaviour and makes no entropy claim.
//
// Parameters (R attempts, B failed boots, threshold) come from PufConfig
// measured at provisioning; nothing here supplies a default.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_puf.hpp"

namespace pqfw {
namespace bsp {

class PufSim final : public hal::IPuf {
 public:
  static constexpr u32 kResponseBytes = 256U;
  static constexpr u32 kSecretBytes = 32U;
  static constexpr u32 kRepetition = 7U;
  static constexpr u32 kHelperBytes = kSecretBytes * 8U * kRepetition / 8U;
  static constexpr u32 kMaxCorrectableBits = 0xFFFFU;

  explicit PufSim(u64 instance_seed) noexcept;

  [[nodiscard]] Result<void> configure(const hal::PufConfig& config) noexcept override;
  [[nodiscard]] Result<u32> enroll(ByteSpan helper_out) noexcept override;
  [[nodiscard]] Result<void> reproduce(ConstByteSpan helper,
                                      ByteSpan secret_out) noexcept override;
  [[nodiscard]] bool enrolled() const noexcept override { return enrolled_; }
  [[nodiscard]] bool fallback_required() const noexcept override {
    return fallback_required_;
  }
  [[nodiscard]] u32 failed_boots() const noexcept override { return failed_boots_; }
  void begin_boot() noexcept override { attempt_ = 0U; }

  // Test controls.
  void set_noise_seed(u64 seed) noexcept { noise_seed_ = seed; }
  void set_error_rate_per_mille(u32 rate) noexcept { error_rate_ = rate; }
  [[nodiscard]] u32 last_corrected_bits() const noexcept { return last_corrected_; }

 private:
  [[nodiscard]] u8 golden_bit(u32 bit) const noexcept;
  [[nodiscard]] u64 next_random(u64& state) const noexcept;
  void fill_golden() noexcept;

  u64 instance_seed_;
  u64 noise_seed_;
  u32 error_rate_;
  hal::PufConfig config_;
  std::array<u8, kResponseBytes> golden_;
  std::array<u8, kSecretBytes> secret_;
  u32 attempt_;
  u32 failed_boots_;
  u32 last_corrected_;
  bool configured_;
  bool enrolled_;
  bool fallback_required_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_PUF_HPP
