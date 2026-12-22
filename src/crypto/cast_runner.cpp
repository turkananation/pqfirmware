#include "pqfw/crypto/cast_runner.hpp"

#include "pqfw/core/ct.hpp"

namespace pqfw {
namespace crypto {

Result<void> CastRunner::run_all() noexcept {
  if (vectors_ == nullptr && count_ != 0U) {
    return Error::kInvalidArgument;
  }
  std::array<u8, 32> output{};
  failures_ = 0U;
  for (usize index = 0U; index < count_; ++index) {
    const CastVector& vector = vectors_[index];
    if (vector.input_length > vector.input.size() ||
        vector.expected_length > vector.expected.size() ||
        vector.expected_length > output.size()) {
      ++failures_;
      passed_ = false;
      return Error::kInvalidLength;
    }
    const Result<CryptoOutcome> outcome = service_.execute(
        vector.id,
        ConstByteSpan(vector.input.data(), vector.input_length),
        ByteSpan(output.data(), output.size()));
    if (outcome.is_err()) {
      ++failures_;
      passed_ = false;
      return outcome.error();
    }
    if (outcome.value().written != vector.expected_length) {
      ++failures_;
      passed_ = false;
      continue;
    }
    if (!ct_equal_bytes(output.data(), vector.expected.data(),
                        vector.expected_length)) {
      ++failures_;
      passed_ = false;
    }
  }
  passed_ = (failures_ == 0U);
  return {};
}

Result<void> CastRunner::run_engine(const abi::PqcoreEngineApi& api,
                                    abi::PqcoreModule module) noexcept {
  if (api.module_self_test == nullptr) {
    return Error::kNotInitialized;
  }
  const abi::PqcoreError error = api.module_self_test(module);
  if (error.code != abi::kPqcoreOk) {
    return Error::kSelfTestFailed;
  }
  return {};
}

}  // namespace crypto
}  // namespace pqfw
