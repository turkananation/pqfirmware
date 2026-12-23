#include "pqfw/crypto/pqcore_backend.hpp"

#include "pqfw/config.hpp"

namespace pqfw {
namespace crypto {

Result<void> PqcoreCryptoBackend::execute(ServiceId id, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept {
  written = 0U;
  if (api_ == nullptr) {
    return Error::kNotInitialized;
  }
  abi::PqcoreServiceOutput service{};
  switch (id) {
    case ServiceId::kSha256: {
      if (api_->module_sha256 == nullptr) {
        return Error::kNotInitialized;
      }
      if (out.size() < pqfw::kHashBytes) {
        return Error::kInvalidLength;
      }
      if (in.size() > 0xFFFF'FFFFU) {
        return Error::kOverflow;
      }
      const abi::PqcoreError error = api_->module_sha256(
          module_, in.data(), static_cast<u32>(in.size()), out.data(), &service);
      if (error.code != abi::kPqcoreOk) {
        return Error::kInternal;
      }
      written = static_cast<u32>(pqfw::kHashBytes);
      return {};
    }
    case ServiceId::kSha3_256: {
      if (api_->module_sha3_256 == nullptr) {
        return Error::kNotInitialized;
      }
      if (out.size() < pqfw::kHashBytes) {
        return Error::kInvalidLength;
      }
      if (in.size() > 0xFFFF'FFFFU) {
        return Error::kOverflow;
      }
      const abi::PqcoreError error = api_->module_sha3_256(
          module_, in.data(), static_cast<u32>(in.size()), out.data(), &service);
      if (error.code != abi::kPqcoreOk) {
        return Error::kInternal;
      }
      written = static_cast<u32>(pqfw::kHashBytes);
      return {};
    }
    case ServiceId::kRandomBytes: {
      if (api_->module_random_bytes == nullptr) {
        return Error::kNotInitialized;
      }
      if ((out.size() == 0U) || (out.size() > 0xFFFF'FFFFU)) {
        return Error::kInvalidLength;
      }
      const abi::PqcoreError error = api_->module_random_bytes(
          module_, out.data(), static_cast<u32>(out.size()), &service);
      if (error.code != abi::kPqcoreOk) {
        return Error::kInternal;
      }
      written = static_cast<u32>(out.size());
      return {};
    }
    case ServiceId::kMlKem512Keygen:
    case ServiceId::kMlKem768Keygen:
    case ServiceId::kMlKem1024Keygen:
    case ServiceId::kMlKem512Encaps:
    case ServiceId::kMlKem768Encaps:
    case ServiceId::kMlKem1024Encaps:
    case ServiceId::kMlKem512Decaps:
    case ServiceId::kMlKem768Decaps:
    case ServiceId::kMlKem1024Decaps:
    case ServiceId::kMlDsa44Keygen:
    case ServiceId::kMlDsa65Keygen:
    case ServiceId::kMlDsa87Keygen:
    case ServiceId::kMlDsa44Sign:
    case ServiceId::kMlDsa65Sign:
    case ServiceId::kMlDsa87Sign:
    case ServiceId::kMlDsa44Verify:
    case ServiceId::kMlDsa65Verify:
    case ServiceId::kMlDsa87Verify:
    case ServiceId::kSlhDsaKeygen:
    case ServiceId::kSlhDsaSign:
    case ServiceId::kSlhDsaVerify:
    case ServiceId::kKeyExportPublic:
    case ServiceId::kKeyRelease:
    case ServiceId::kLmsSign:
    case ServiceId::kTestEcho:
    default:
      return Error::kUnsupported;
  }
}
}  // namespace crypto
}  // namespace pqfw
