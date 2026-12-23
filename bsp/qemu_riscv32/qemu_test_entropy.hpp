#ifndef PQFW_BSP_QEMU_RISCV32_QEMU_TEST_ENTROPY_HPP
#define PQFW_BSP_QEMU_RISCV32_QEMU_TEST_ENTROPY_HPP

// Deterministic entropy source for the qemu RV32 bring-up.
//
// This is a TEST SOURCE, not a random number generator and not a fallback:
// qemu models no TRNG, so the bring-up uses a seeded xorshift stream to
// exercise the bus-driver contract (hal::IEntropy) and the health gate. The
// seed is public and the stream is reproducible. Entropy policy stays with
// pqcore-entropy; nothing here conditions or stretches.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_entropy.hpp"

namespace pqfw {
namespace bsp {

class QemuTestEntropy final : public hal::IEntropy {
 public:
  explicit QemuTestEntropy(u32 seed = 0xC0FFEEU) noexcept
      : state_(seed == 0U ? 1U : seed), health_(hal::EntropyHealth::kReady),
        bytes_served_(0U) {}

  [[nodiscard]] Result<void> get_bytes(ByteSpan out) noexcept override {
    if (health_ != hal::EntropyHealth::kReady) {
      return Error::kEntropyFailure;
    }
    for (usize index = 0U; index < out.size(); ++index) {
      u32 value = state_;
      value ^= value << 13U;
      value ^= value >> 17U;
      value ^= value << 5U;
      state_ = value;
      out[index] = static_cast<u8>(value & 0xFFU);
      ++bytes_served_;
    }
    return {};
  }

  [[nodiscard]] hal::EntropyHealth health() const noexcept override {
    return health_;
  }
  [[nodiscard]] u8 min_entropy_bits_per_byte() const noexcept override {
    return 8U;
  }
  void zeroize() noexcept override { state_ = 1U; }

  // Test controls.
  void set_health(hal::EntropyHealth health) noexcept { health_ = health; }
  void reseed(u32 seed) noexcept { state_ = seed == 0U ? 1U : seed; }
  [[nodiscard]] u32 bytes_served() const noexcept { return bytes_served_; }

 private:
  u32 state_;
  hal::EntropyHealth health_;
  u32 bytes_served_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_RISCV32_QEMU_TEST_ENTROPY_HPP
