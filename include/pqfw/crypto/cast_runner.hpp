#ifndef PQFW_CRYPTO_CAST_RUNNER_HPP
#define PQFW_CRYPTO_CAST_RUNNER_HPP

// Known-answer test (CAST) runner.
//
// Vectors are a fixed caller-provided table; the runner never allocates and
// stops at the first failure. A CAST passing against a stub backend proves
// nothing about cryptography: it only proves the dispatch and comparison
// plumbing.

#include <array>

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/crypto_service.hpp"

namespace pqfw {
namespace crypto {

struct CastVector {
  ServiceId id;
  std::array<u8, 32> input;
  std::array<u8, 32> expected;
  usize input_length;
  usize expected_length;
};

class CastRunner {
 public:
  CastRunner(CryptoService& service, const CastVector* vectors,
             usize count) noexcept
      : service_(service), vectors_(vectors), count_(count), passed_(false),
        failures_(0U) {}

  CastRunner(const CastRunner&) = delete;
  CastRunner& operator=(const CastRunner&) = delete;
  CastRunner(CastRunner&&) = delete;
  CastRunner& operator=(CastRunner&&) = delete;
  ~CastRunner() = default;

  [[nodiscard]] Result<void> run_all() noexcept;

  // Engine-backed CAST: runs pqcore's known-answer self tests on a module in
  // the self-testing lifecycle state. Fails closed when the engine table has
  // no self-test entry point.
  [[nodiscard]] static Result<void> run_engine(
      const abi::PqcoreEngineApi& api, abi::PqcoreModule module) noexcept;

  [[nodiscard]] bool passed() const noexcept { return passed_; }
  [[nodiscard]] usize failures() const noexcept { return failures_; }

 private:
  CryptoService& service_;
  const CastVector* vectors_;
  usize count_;
  bool passed_;
  usize failures_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_CAST_RUNNER_HPP
