#include "pqfw/crypto/drbg_manager.hpp"

#include <array>

#include "pqfw/crypto/entropy_manager.hpp"

namespace pqfw {
namespace crypto {

DrbgManager::DrbgManager(hal::IEntropy& source,
                         const abi::PqcoreEngineApi& api,
                         abi::PqcoreModule module,
                         const EntropySourceDeclaration& declaration) noexcept
    : source_(source), api_(api), module_(module), declaration_(declaration),
      generated_calls_(0U), reseeds_(0U), since_reseed_(0U),
      initialized_(false), latched_(false), reseed_requested_(false) {}

Result<void> DrbgManager::latch(Error error) noexcept {
  latched_ = true;
  initialized_ = false;
  source_.zeroize();
  return error;
}

Result<void> DrbgManager::reseed() noexcept {
  if (latched_) {
    return Error::kFaultLatched;
  }
  if (api_.module_instantiate_drbg == nullptr ||
      api_.module_declare_entropy_source == nullptr) {
    return latch(Error::kNotInitialized);
  }
  if (source_.health() != hal::EntropyHealth::kReady) {
    return latch(Error::kEntropyFailure);
  }
  EntropyManager entropy(source_);
  std::array<u8, kSeedBytes> seed{};
  const Result<void> filled =
      entropy.fill(ByteSpan(seed.data(), seed.size()));
  if (filled.is_err()) {
    return latch(filled.error());
  }
  const abi::PqcoreError declared =
      api_.module_declare_entropy_source(module_, declaration_.source_class,
                                         declaration_.assessed_min_entropy_bits);
  if (declared.code != abi::kPqcoreOk) {
    return latch(Error::kEntropyFailure);
  }
  const abi::PqcoreError instantiated = api_.module_instantiate_drbg(
      module_, seed.data(), static_cast<u32>(seed.size()));
  for (usize index = 0U; index < seed.size(); ++index) {
    seed[index] = 0U;
  }
  if (instantiated.code != abi::kPqcoreOk) {
    return latch(Error::kEntropyFailure);
  }
  ++reseeds_;
  since_reseed_ = 0U;
  reseed_requested_ = false;
  initialized_ = true;
  return {};
}

Result<void> DrbgManager::initialize() noexcept {
  if (latched_) {
    return Error::kFaultLatched;
  }
  return reseed();
}

Result<void> DrbgManager::generate(ByteSpan out) noexcept {
  if (latched_) {
    return Error::kFaultLatched;
  }
  if (!initialized_) {
    return Error::kNotInitialized;
  }
  if (reseed_requested_ || since_reseed_ >= kReseedInterval) {
    const Result<void> reseeded = reseed();
    if (reseeded.is_err()) {
      return reseeded.error();
    }
  }
  if (api_.module_random_bytes == nullptr) {
    return latch(Error::kNotInitialized);
  }
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError drawn = api_.module_random_bytes(
      module_, out.data(), static_cast<u32>(out.size()), &service);
  if (drawn.code != abi::kPqcoreOk) {
    return latch(Error::kEntropyFailure);
  }
  ++generated_calls_;
  ++since_reseed_;
  return {};
}

Result<void> DrbgManager::request_reseed() noexcept {
  if (latched_) {
    return Error::kFaultLatched;
  }
  reseed_requested_ = true;
  return {};
}

}  // namespace crypto
}  // namespace pqfw
