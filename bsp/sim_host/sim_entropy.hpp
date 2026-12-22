#ifndef PQFW_BSP_SIM_HOST_SIM_ENTROPY_HPP
#define PQFW_BSP_SIM_HOST_SIM_ENTROPY_HPP

// Deterministic host entropy source.
//
// This is a test vector source, NOT a random number generator and NOT a
// fallback: it is the platform "raw bytes" driver behind hal::IEntropy in the
// simulation only. Policy (health tests, conditioning, DRBG) belongs to
// pqcore-entropy and is not implemented here.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_entropy.hpp"

namespace pqfw {
namespace bsp {

class SimEntropy final : public hal::IEntropy {
 public:
  explicit SimEntropy(u32 seed = 0x12345678U) noexcept
      : state_(seed == 0U ? 1U : seed), health_(hal::EntropyHealth::kReady),
        min_entropy_bits_(8U), bytes_served_(0U) {}

  [[nodiscard]] Result<void> get_bytes(ByteSpan out) noexcept override {
    if (health_ != hal::EntropyHealth::kReady) {
      return Error::kEntropyFailure;
    }
    for (usize index = 0U; index < out.size(); ++index) {
      // xorshift32: deterministic filler for tests only.
      u32 value = state_;
      value ^= value << 13U;
      value ^= value >> 17U;
      value ^= value << 5U;
      state_ = value;
      out[index] = static_cast<u8>(value & 0xFFU);
      if (bytes_served_ != 0xFFFFFFFFU) {
        ++bytes_served_;
      }
    }
    return {};
  }

  [[nodiscard]] hal::EntropyHealth health() const noexcept override {
    return health_;
  }
  [[nodiscard]] u8 min_entropy_bits_per_byte() const noexcept override {
    return min_entropy_bits_;
  }
  void zeroize() noexcept override { state_ = 1U; }

  // Test controls.
  void set_health(hal::EntropyHealth health) noexcept { health_ = health; }
  void reseed(u32 seed) noexcept { state_ = seed == 0U ? 1U : seed; }
  [[nodiscard]] u32 bytes_served() const noexcept { return bytes_served_; }

 private:
  u32 state_;
  hal::EntropyHealth health_;
  u8 min_entropy_bits_;
  u32 bytes_served_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_ENTROPY_HPP
