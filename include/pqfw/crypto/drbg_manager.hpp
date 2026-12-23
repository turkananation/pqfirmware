#ifndef PQFW_CRYPTO_DRBG_MANAGER_HPP
#define PQFW_CRYPTO_DRBG_MANAGER_HPP

// DRBG front end: entropy in, bounded random bytes out.
//
// Policy boundary (locked roadmap decision 2): pqcore-entropy owns the SP
// 800-90B startup and continuous health tests, conditioning and the DRBG.
// Firmware supplies raw bytes from the BSP behind hal::IEntropy, declares the
// source to the module, and enforces a reseed policy. It never conditions,
// whitens or stretches entropy itself and has no fallback RNG.
//
// Fail-closed: an unhealthy source, a failed entropy read, a failed module
// call or an exhausted reseed window latches this object; every later request
// returns kFaultLatched until a successful re-initialization.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_entropy.hpp"

namespace pqfw {
namespace crypto {

// What the BSP declares about its source. This is an integrator declaration,
// not an entropy assessment: the class names come from the pqcore ABI and the
// assessed bits are supplied by the platform owner.
struct EntropySourceDeclaration {
  u8 source_class;
  u16 assessed_min_entropy_bits;
};

class DrbgManager {
 public:
  // Requests after which a reseed is required; 0 is invalid.
  static constexpr u32 kReseedInterval = 64U;
  // One seed request is bounded like every other driver loop.
  static constexpr usize kSeedBytes = 48U;

  DrbgManager(hal::IEntropy& source, const abi::PqcoreEngineApi& api,
              abi::PqcoreModule module,
              const EntropySourceDeclaration& declaration) noexcept;

  DrbgManager(const DrbgManager&) = delete;
  DrbgManager& operator=(const DrbgManager&) = delete;
  DrbgManager(DrbgManager&&) = delete;
  DrbgManager& operator=(DrbgManager&&) = delete;
  ~DrbgManager() = default;

  // Declares the source and instantiates the DRBG through the module
  // boundary. Fails closed and latches on any error.
  [[nodiscard]] Result<void> initialize() noexcept;

  // Draws `out.size()` bytes. Reseeds first when the window is exhausted.
  [[nodiscard]] Result<void> generate(ByteSpan out) noexcept;

  // Forces a reseed at the next generate() (for example after a lifecycle
  // event). Refused once latched.
  [[nodiscard]] Result<void> request_reseed() noexcept;

  [[nodiscard]] bool is_latched() const noexcept { return latched_; }
  [[nodiscard]] u32 generated_calls() const noexcept { return generated_calls_; }
  [[nodiscard]] u32 reseeds() const noexcept { return reseeds_; }
  [[nodiscard]] u32 since_reseed() const noexcept { return since_reseed_; }
  [[nodiscard]] hal::EntropyHealth health() const noexcept { return source_.health(); }

 private:
  [[nodiscard]] Result<void> reseed() noexcept;
  [[nodiscard]] Result<void> latch(Error error) noexcept;

  hal::IEntropy& source_;
  const abi::PqcoreEngineApi& api_;
  abi::PqcoreModule module_;
  EntropySourceDeclaration declaration_;
  u32 generated_calls_;
  u32 reseeds_;
  u32 since_reseed_;
  bool initialized_;
  bool latched_;
  bool reseed_requested_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_DRBG_MANAGER_HPP
