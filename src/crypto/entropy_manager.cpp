#include "pqfw/crypto/entropy_manager.hpp"

namespace pqfw {
namespace crypto {

Result<void> EntropyManager::fill(ByteSpan out) noexcept {
  if (out.empty()) {
    return {};
  }
  if (out.size() > kMaxRequestBytes) {
    return Error::kOutOfRange;
  }
  if (!is_ready()) {
    return Error::kEntropyFailure;
  }
  if (requests_ != 0xFFFFFFFFU) {
    ++requests_;
  }
  return source_.get_bytes(out);
}

}  // namespace crypto
}  // namespace pqfw
