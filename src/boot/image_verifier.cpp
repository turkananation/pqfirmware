#include "pqfw/boot/image_verifier.hpp"

#include <array>

#include "pqfw/core/ct.hpp"

namespace pqfw {
namespace boot {

Result<void> StubSignatureVerifier::verify(SignatureAlgorithm algorithm,
                                           ConstByteSpan header_prefix,
                                           ConstByteSpan payload,
                                           ConstByteSpan signature) noexcept {
  static_cast<void>(algorithm);
  static_cast<void>(header_prefix);
  static_cast<void>(payload);
  static_cast<void>(signature);
  return Error::kUnsupported;
}

ImageVerifier::ImageVerifier(IHashProvider& hash,
                             ISignatureVerifier& signature) noexcept
    : hash_(hash), signature_(signature) {}

Result<VerifiedImage> ImageVerifier::verify(ConstByteSpan image,
                                            u32 expected_sku_mask) noexcept {
  if (image.size() < pqfw::kImageHeaderBytes) {
    return Error::kInvalidLength;
  }
  const Result<ConstByteSpan> header_bytes =
      image.first(pqfw::kImageHeaderBytes);
  if (header_bytes.is_err()) {
    return header_bytes.error();
  }
  const Result<ImageHeader> parsed = parse_image_header(header_bytes.value());
  if (parsed.is_err()) {
    return parsed.error();
  }
  const ImageHeader header = parsed.value();

  const u32 max_payload = static_cast<u32>(pqfw::kMaxBootPayloadBytes);
  const Result<void> validity =
      validate_image_header(header, expected_sku_mask, max_payload);
  if (validity.is_err()) {
    return validity.error();
  }
  if (header.image_size > image.size() - pqfw::kImageHeaderBytes) {
    return Error::kInvalidLength;
  }
  const Result<ConstByteSpan> payload =
      image.subspan(pqfw::kImageHeaderBytes, header.image_size);
  if (payload.is_err()) {
    return payload.error();
  }

  // Signature bytes: inline in the header field, or detached after the
  // payload when the header carries a signature descriptor.
  const usize signed_bytes = pqfw::kImageHeaderBytes + header.image_size;
  if (image.size() < signed_bytes) {
    return Error::kInvalidLength;
  }
  ConstByteSpan signature(header.signature.data(), header.signature.size());
  if (image.size() != signed_bytes) {
    const Result<SignatureDescriptor> descriptor =
        parse_signature_descriptor(header.signature);
    if (descriptor.is_err()) {
      return Error::kInvalidLength;  // trailing bytes without a descriptor
    }
    if (descriptor.value().algorithm != header.sig_algo) {
      return Error::kInvalidArgument;
    }
    if (descriptor.value().signature_offset != signed_bytes ||
        descriptor.value().signature_length == 0U) {
      return Error::kInvalidLength;
    }
    const Result<ConstByteSpan> detached = image.subspan(
        descriptor.value().signature_offset, descriptor.value().signature_length);
    if (detached.is_err()) {
      return Error::kInvalidLength;
    }
    if (image.size() != signed_bytes + descriptor.value().signature_length) {
      return Error::kInvalidLength;
    }
    signature = detached.value();
  }

  std::array<u8, pqfw::kHashBytes> digest{};
  const Result<void> hashed =
      hash_.hash32(payload.value(), ByteSpan(digest.data(), digest.size()));
  if (hashed.is_err()) {
    return hashed.error();
  }
  if (!ct_equal_bytes(digest.data(), header.image_hash.data(),
                      pqfw::kHashBytes)) {
    return Error::kIntegrityFailed;
  }

  const Result<ConstByteSpan> prefix = header_bytes.value().first(kHeaderCrcOffset);
  if (prefix.is_err()) {
    return prefix.error();
  }
  const Result<void> signature_result =
      signature_.verify(static_cast<SignatureAlgorithm>(header.sig_algo),
                        prefix.value(), payload.value(), signature);
  if (signature_result.is_err()) {
    return signature_result.error();
  }

  return VerifiedImage{header.svn, header.image_size,
                       static_cast<SignatureAlgorithm>(header.sig_algo)};
}

}  // namespace boot
}  // namespace pqfw
