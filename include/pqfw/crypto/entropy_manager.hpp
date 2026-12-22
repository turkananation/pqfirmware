#ifndef PQFW_CRYPTO_ENTROPY_MANAGER_HPP
#define PQFW_CRYPTO_ENTROPY_MANAGER_HPP

// Entropy bus front end.
//
// Policy boundary (locked roadmap decision 2): pqcore-entropy owns startup
// and continuous health tests, SHAKE256 conditioning, the DRBG, and the
// fail-latched adapter. Firmware only forwards bounded requests to the
// platform source and refuses when the source is not healthy. There is no
// fallback RNG, no whitening, and no stretching here.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_entropy.hpp"

namespace pqfw {
namespace crypto {

class EntropyManager {
 public:
  // Upper bound on one raw request, so every loop in a driver has a static
  // bound independent of the caller.
  static constexpr usize kMaxRequestBytes = 256U;

  explicit EntropyManager(hal::IEntropy& source) noexcept
      : source_(source), requests_(0U) {}

  EntropyManager(const EntropyManager&) = delete;
  EntropyManager& operator=(const EntropyManager&) = delete;
  EntropyManager(EntropyManager&&) = delete;
  EntropyManager& operator=(EntropyManager&&) = delete;
  ~EntropyManager() = default;

  // Copies raw source bytes. Refuses when the source is not kReady or the
  // request exceeds kMaxRequestBytes; never synthesizes output.
  [[nodiscard]] Result<void> fill(ByteSpan out) noexcept;

  [[nodiscard]] bool is_ready() const noexcept {
    return source_.health() == hal::EntropyHealth::kReady;
  }

  [[nodiscard]] hal::EntropyHealth health() const noexcept {
    return source_.health();
  }

  [[nodiscard]] u32 requests() const noexcept { return requests_; }

  void zeroize() noexcept { source_.zeroize(); }

 private:
  hal::IEntropy& source_;
  u32 requests_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_ENTROPY_MANAGER_HPP
