#ifndef PQFW_CRYPTO_PCT_RUNNER_HPP
#define PQFW_CRYPTO_PCT_RUNNER_HPP

// Pairwise consistency tests.
//
// Two paths exist:
//   - run(): repeats a deterministic service and compares outputs (plumbing).
//   - run_engine(): a real keygen/sign/verify (ML-DSA) or
//     keygen/encaps/decaps (ML-KEM) pair through the pqcore engine.
//
// A failed PCT must be treated as a fatal self-test failure: the caller
// latches the FIPS error and starts zeroization.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/crypto_service.hpp"

namespace pqfw {
namespace crypto {

enum class PctAlgorithm : u8 {
  kMlDsa65 = 1,
  kMlDsa87 = 2,
  kMlKem768 = 3,
};

class PctRunner {
 public:
  explicit PctRunner(CryptoService& service) noexcept
      : service_(service), passed_(false), runs_(0U) {}

  PctRunner(const PctRunner&) = delete;
  PctRunner& operator=(const PctRunner&) = delete;
  PctRunner(PctRunner&&) = delete;
  PctRunner& operator=(PctRunner&&) = delete;
  ~PctRunner() = default;

  // Runs `id` twice over the same input and compares the outputs. The output
  // buffer must be at least the produced length.
  [[nodiscard]] Result<void> run(ServiceId id, ConstByteSpan input,
                                 ByteSpan scratch) noexcept;

  // Real PCT against the pqcore engine. `corrupt_public_key_for_test` flips
  // the verification key after key generation; it is compiled out of any
  // build without PQFW_FAULT_INJECTION.
  [[nodiscard]] static Result<void> run_engine(
      const abi::PqcoreEngineApi& api, abi::PqcoreModule module,
      PctAlgorithm algorithm, bool corrupt_public_key_for_test = false) noexcept;

  [[nodiscard]] bool passed() const noexcept { return passed_; }
  [[nodiscard]] u32 runs() const noexcept { return runs_; }

 private:
  CryptoService& service_;
  bool passed_;
  u32 runs_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_PCT_RUNNER_HPP
