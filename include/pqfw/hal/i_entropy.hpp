#ifndef PQFW_HAL_I_ENTROPY_HPP
#define PQFW_HAL_I_ENTROPY_HPP

// Raw entropy source contract.
//
// Boundary: pqcore-entropy owns entropy POLICY (SP 800-90B startup and
// continuous health tests, SHAKE256 conditioning, DRBG, fail-latched
// adapter). Firmware implements only the bus driver behind this interface and
// never substitutes, conditions, or stretches entropy. A source that is not
// healthy stops key generation and hedged signing; there is no fallback RNG.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

enum class EntropyHealth : u8 {
  kReady = 0,
  kNotSeeded = 1,
  kStartupTestFailed = 2,
  kContinuousTestFailed = 3,
  kStalled = 4,
};

class IEntropy {
 public:
  IEntropy() = default;
  IEntropy(const IEntropy&) = delete;
  IEntropy& operator=(const IEntropy&) = delete;
  IEntropy(IEntropy&&) = delete;
  IEntropy& operator=(IEntropy&&) = delete;

  // Copies raw source bytes. Must never synthesize output when the source is
  // unhealthy; it returns kEntropyFailure instead.
  [[nodiscard]] virtual Result<void> get_bytes(ByteSpan out) noexcept = 0;

  // Health as assessed by the owning entropy policy layer.
  [[nodiscard]] virtual EntropyHealth health() const noexcept = 0;

  // Declared assessed min-entropy per byte, in bits (0..8). Consumed by the
  // pqcore-entropy declaration path, never computed here.
  [[nodiscard]] virtual u8 min_entropy_bits_per_byte() const noexcept = 0;

  // Scrubs any driver-side buffered source material.
  virtual void zeroize() noexcept = 0;

 protected:
  ~IEntropy() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_ENTROPY_HPP
