#ifndef PQFW_CRYPTO_PQCORE_BACKEND_HPP
#define PQFW_CRYPTO_PQCORE_BACKEND_HPP

// pqcore-backed implementation of the generic crypto service.
//
// Only the services that fit the uniform (input, output) contract are bound:
// SHA-256 and random bytes. Key generation, signing and verification need
// multiple descriptors and are exposed through their dedicated entry points
// (PCT/CAST runners and the boot providers), not through this generic
// interface. Every unbound service returns kUnsupported.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/crypto/crypto_service.hpp"

namespace pqfw {
namespace crypto {

class PqcoreCryptoBackend final : public ICryptoBackend {
 public:
  PqcoreCryptoBackend(const abi::PqcoreEngineApi& api,
                      abi::PqcoreModule module) noexcept
      : api_(&api), module_(module) {}

  [[nodiscard]] Result<void> execute(ServiceId id, ConstByteSpan in,
                                    ByteSpan out, u32& written) noexcept override;

 private:
  const abi::PqcoreEngineApi* api_;
  abi::PqcoreModule module_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_PQCORE_BACKEND_HPP
