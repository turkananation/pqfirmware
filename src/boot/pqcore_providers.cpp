#include "pqfw/boot/pqcore_providers.hpp"

#include <array>

#include "pqfw/config.hpp"

namespace pqfw {
namespace boot {

namespace {

constexpr bool fits_u32(usize value) noexcept {
  return value <= 0xFFFF'FFFFU;
}

Result<void> map_pqcore_error(abi::PqcoreError error) noexcept {
  switch (error.code) {
    case abi::kPqcoreOk:
      return {};
    case abi::kPqcoreInvalidArgument:
      return Error::kInvalidArgument;
    case abi::kPqcoreInvalidLength:
      return Error::kInvalidLength;
    case abi::kPqcoreOutOfRange:
      return Error::kOutOfRange;
    case abi::kPqcoreOverflow:
      return Error::kOverflow;
    case abi::kPqcoreUnsupported:
      return Error::kUnsupported;
    case abi::kPqcoreNotInitialized:
      return Error::kNotInitialized;
    case abi::kPqcoreInvalidState:
      return Error::kInvalidState;
    case abi::kPqcoreSelfTestFailed:
      return Error::kSelfTestFailed;
    case abi::kPqcoreIntegrityFailed:
      return Error::kIntegrityFailed;
    case abi::kPqcoreEntropyFailure:
      return Error::kEntropyFailure;
    case abi::kPqcoreAuthenticationFailed:
      return Error::kAuthenticationFailed;
    case abi::kPqcoreInternal:
      return Error::kInternal;
    default:
      return Error::kInternal;
  }
}

constexpr abi::PqcoreConstBuffer input_buffer_of(const u8* data,
                                                 usize length) noexcept {
  return abi::PqcoreConstBuffer{data, static_cast<u32>(length), 0U};
}

}  // namespace

Result<void> PqcoreHashProvider::hash32(ConstByteSpan data,
                                        ByteSpan digest_out) noexcept {
  if ((api_ == nullptr) || (api_->module_sha3_256 == nullptr)) {
    return Error::kNotInitialized;
  }
  if (digest_out.size() < pqfw::kHashBytes) {
    return Error::kInvalidLength;
  }
  if (!fits_u32(data.size())) {
    return Error::kOverflow;
  }
  const u8 empty = 0U;
  const u8* input = (data.size() == 0U) ? &empty : data.data();
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      api_->module_sha3_256(module_, input, static_cast<u32>(data.size()),
                           digest_out.data(), &service);
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error);
  }
  return {};
}

Result<void> PqcoreSignatureVerifier::verify(SignatureAlgorithm algorithm,
                                             ConstByteSpan header_prefix,
                                             ConstByteSpan payload,
                                             ConstByteSpan signature) noexcept {
  if (api_ == nullptr) {
    return Error::kNotInitialized;
  }
  if (!fits_u32(header_prefix.size()) || !fits_u32(payload.size()) ||
      !fits_u32(signature.size()) || !fits_u32(public_key_.size())) {
    return Error::kOverflow;
  }

  abi::PqcoreConstBuffer public_key{public_key_.data(),
                                    static_cast<u32>(public_key_.size()), 0U};
  abi::PqcoreConstBuffer message{payload.data(), static_cast<u32>(payload.size()),
                                 0U};
  abi::PqcoreConstBuffer context{header_prefix.data(),
                                 static_cast<u32>(header_prefix.size()), 0U};
  abi::PqcoreConstBuffer signature_buffer{signature.data(),
                                          static_cast<u32>(signature.size()), 0U};
  abi::PqcoreServiceOutput service{};
  abi::PqcoreError error{};

  switch (algorithm) {
    case SignatureAlgorithm::kMlDsa65:
      if (api_->mldsa65_verify == nullptr) {
        return Error::kNotInitialized;
      }
      if (public_key_.size() != abi::kPqcoreMldsa65PublicKeyBytes) {
        return Error::kInvalidLength;
      }
      error = api_->mldsa65_verify(module_, public_key, message, context,
                                   signature_buffer, &service);
      break;
    case SignatureAlgorithm::kMlDsa87:
      if (api_->mldsa87_verify == nullptr) {
        return Error::kNotInitialized;
      }
      if (public_key_.size() != abi::kPqcoreMldsa87PublicKeyBytes) {
        return Error::kInvalidLength;
      }
      error = api_->mldsa87_verify(module_, public_key, message, context,
                                   signature_buffer, &service);
      break;
    case SignatureAlgorithm::kLms:
      return verify_lms(false, header_prefix, payload, signature);
    case SignatureAlgorithm::kHss:
      return verify_lms(true, header_prefix, payload, signature);
    default:
      return Error::kUnsupported;
  }

  last_indicator_ = service.indicator;
  return map_pqcore_error(error);
}

Result<void> PqcoreSignatureVerifier::verify_lms(bool hss,
                                                 ConstByteSpan header_prefix,
                                                 ConstByteSpan payload,
                                                 ConstByteSpan signature) noexcept {
  if (payload.size() > pqfw::kMaxBootPayloadBytes) {
    return Error::kOutOfRange;
  }
  const auto verify_fn = hss ? api_->hss_verify : api_->lms_verify;
  if (verify_fn == nullptr) {
    return Error::kNotInitialized;
  }

  // LMS/HSS has no context parameter: bind the header prefix into the signed
  // message explicitly. The extent is bounded by the boot payload policy.
  std::array<u8, pqfw::boot::kHeaderCrcOffset + pqfw::kMaxBootPayloadBytes> staged{};
  u32 staged_length = 0U;
  if (add_overflow32(static_cast<u32>(header_prefix.size()),
                     static_cast<u32>(payload.size()), staged_length) ||
      (staged_length > staged.size())) {
    return Error::kOutOfRange;
  }
  const usize length = static_cast<usize>(staged_length);
  for (usize index = 0U; index < header_prefix.size(); ++index) {
    staged[index] = header_prefix[index];
  }
  for (usize index = 0U; index < payload.size(); ++index) {
    staged[header_prefix.size() + index] = payload[index];
  }

  if (hss && (api_->hss_public_key_levels != nullptr)) {
    u32 levels = 0U;
    const abi::PqcoreError parsed = api_->hss_public_key_levels(
        public_key_.data(), static_cast<u32>(public_key_.size()), &levels);
    if (parsed.code != abi::kPqcoreOk) {
      return map_pqcore_error(parsed);
    }
    if ((levels == 0U) || (levels > 8U)) {
      return Error::kInvalidLength;
    }
  }

  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      verify_fn(module_,
                input_buffer_of(public_key_.data(), public_key_.size()),
                input_buffer_of(staged.data(), length),
                input_buffer_of(signature.data(), signature.size()), &service);
  last_indicator_ = service.indicator;
  return map_pqcore_error(error);
}

}  // namespace boot
}  // namespace pqfw
