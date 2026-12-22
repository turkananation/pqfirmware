#include "pqfw/crypto/crypto_service.hpp"

namespace pqfw {
namespace crypto {

Result<CryptoOutcome> CryptoService::execute(ServiceId id, ConstByteSpan in,
                                             ByteSpan out) noexcept {
  u32 written = 0U;
  const Result<void> result = backend_.execute(id, in, out, written);
  if (result.is_err()) {
    return result.error();
  }
  if (written > out.size()) {
    return Error::kInternal;
  }
  return CryptoOutcome{is_approved_algorithm(id), written};
}

Result<void> StubCryptoBackend::execute(ServiceId id, ConstByteSpan in,
                                        ByteSpan out, u32& written) noexcept {
  static_cast<void>(id);
  static_cast<void>(in);
  static_cast<void>(out);
  written = 0U;
  return Error::kUnsupported;
}

Result<void> TestEchoBackend::execute(ServiceId id, ConstByteSpan in,
                                      ByteSpan out, u32& written) noexcept {
  if (id != ServiceId::kTestEcho) {
    written = 0U;
    return Error::kUnsupported;
  }
  const usize count = min_value(in.size(), out.size());
  for (usize index = 0U; index < count; ++index) {
    out[index] = in[index];
  }
  written = static_cast<u32>(count);
  return {};
}

}  // namespace crypto
}  // namespace pqfw
