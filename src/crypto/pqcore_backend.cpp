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
    case ServiceId::kShake128:
    case ServiceId::kShake256:
    case ServiceId::kLmsVerify:
    case ServiceId::kHssVerify:
    case ServiceId::kSlhDsaSha2_128fHashSign:
    case ServiceId::kSlhDsaSha2_128fHashVerify:
    case ServiceId::kSlhDsaSha2_128sKeygen:
    case ServiceId::kSlhDsaSha2_128sSign:
    case ServiceId::kSlhDsaSha2_128sVerify:
    case ServiceId::kSlhDsaSha2_192sKeygen:
    case ServiceId::kSlhDsaSha2_192sSign:
    case ServiceId::kSlhDsaSha2_192sVerify:
    case ServiceId::kSlhDsaSha2_192fKeygen:
    case ServiceId::kSlhDsaSha2_192fSign:
    case ServiceId::kSlhDsaSha2_192fVerify:
    case ServiceId::kSlhDsaSha2_256sKeygen:
    case ServiceId::kSlhDsaSha2_256sSign:
    case ServiceId::kSlhDsaSha2_256sVerify:
    case ServiceId::kSlhDsaSha2_256fKeygen:
    case ServiceId::kSlhDsaSha2_256fSign:
    case ServiceId::kSlhDsaSha2_256fVerify:
    case ServiceId::kSlhDsaShake128sKeygen:
    case ServiceId::kSlhDsaShake128sSign:
    case ServiceId::kSlhDsaShake128sVerify:
    case ServiceId::kSlhDsaShake128fKeygen:
    case ServiceId::kSlhDsaShake128fSign:
    case ServiceId::kSlhDsaShake128fVerify:
    case ServiceId::kSlhDsaShake192sKeygen:
    case ServiceId::kSlhDsaShake192sSign:
    case ServiceId::kSlhDsaShake192sVerify:
    case ServiceId::kSlhDsaShake192fKeygen:
    case ServiceId::kSlhDsaShake192fSign:
    case ServiceId::kSlhDsaShake192fVerify:
    case ServiceId::kSlhDsaShake256sKeygen:
    case ServiceId::kSlhDsaShake256sSign:
    case ServiceId::kSlhDsaShake256sVerify:
    case ServiceId::kSlhDsaShake256fKeygen:
    case ServiceId::kSlhDsaShake256fSign:
    case ServiceId::kSlhDsaShake256fVerify:
    case ServiceId::kFnDsa512Keygen:
    case ServiceId::kFnDsa512Sign:
    case ServiceId::kFnDsa512Verify:
    case ServiceId::kFnDsa1024Keygen:
    case ServiceId::kFnDsa1024Sign:
    case ServiceId::kFnDsa1024Verify:
    case ServiceId::kHqc128Keygen:
    case ServiceId::kHqc128Encaps:
    case ServiceId::kHqc128Decaps:
    case ServiceId::kHqc192Keygen:
    case ServiceId::kHqc192Encaps:
    case ServiceId::kHqc192Decaps:
    case ServiceId::kHqc256Keygen:
    case ServiceId::kHqc256Encaps:
    case ServiceId::kHqc256Decaps:
    case ServiceId::kLmsSign:
    case ServiceId::kTestEcho:
    default:
      return Error::kUnsupported;
  }
}
}  // namespace crypto
}  // namespace pqfw
