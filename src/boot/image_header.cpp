#include "pqfw/boot/image_header.hpp"

#include "pqfw/core/crc32c.hpp"

namespace pqfw {
namespace boot {

namespace {

// Serializes the CRC-covered prefix (0x00..0x37) into a fixed 0x38-byte
// buffer. No allocation and no dependency on struct padding.
void serialize_prefix(const ImageHeader& header, ByteSpan out) noexcept {
  write_be32(out.data() + kHeaderMagicOffset, header.magic);
  write_be32(out.data() + kHeaderVersionOffset, header.version);
  write_be32(out.data() + kHeaderSvnOffset, header.svn);
  write_be32(out.data() + kHeaderSkuOffset, header.target_sku_mask);
  write_be32(out.data() + kHeaderImageSizeOffset, header.image_size);
  write_be32(out.data() + kHeaderSigAlgoOffset, header.sig_algo);
  for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
    out[kHeaderHashOffset + index] = header.image_hash[index];
  }
}

}  // namespace

u32 compute_header_crc32c(const ImageHeader& header) noexcept {
  std::array<u8, kHeaderCrcOffset> prefix{};
  serialize_prefix(header, ByteSpan(prefix.data(), prefix.size()));
  return crc32c(ConstByteSpan(prefix.data(), prefix.size()));
}

Result<ImageHeader> parse_image_header(ConstByteSpan bytes) noexcept {
  if (bytes.size() < pqfw::kImageHeaderBytes) {
    return Error::kInvalidLength;
  }
  const Result<u32> magic = read_be32(bytes, kHeaderMagicOffset);
  if (magic.is_err()) {
    return magic.error();
  }
  if (magic.value() != kImageMagic) {
    return Error::kInvalidArgument;
  }
  ImageHeader header{};
  const Result<u32> version = read_be32(bytes, kHeaderVersionOffset);
  const Result<u32> svn = read_be32(bytes, kHeaderSvnOffset);
  const Result<u32> sku = read_be32(bytes, kHeaderSkuOffset);
  const Result<u32> size = read_be32(bytes, kHeaderImageSizeOffset);
  const Result<u32> algo = read_be32(bytes, kHeaderSigAlgoOffset);
  if (version.is_err() || svn.is_err() || sku.is_err() || size.is_err() ||
      algo.is_err()) {
    return Error::kInvalidLength;
  }
  header.magic = magic.value();
  header.version = version.value();
  header.svn = svn.value();
  header.target_sku_mask = sku.value();
  header.image_size = size.value();
  header.sig_algo = algo.value();
  for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
    header.image_hash[index] = bytes[kHeaderHashOffset + index];
  }
  const Result<u32> crc = read_be32(bytes, kHeaderCrcOffset);
  if (crc.is_err()) {
    return crc.error();
  }
  header.header_crc32c = crc.value();
  for (usize index = 0U; index < pqfw::kImageSignatureBytes; ++index) {
    header.signature[index] = bytes[kHeaderSignatureOffset + index];
  }
  return header;
}

Result<void> serialize_image_header(const ImageHeader& header,
                                    ByteSpan out) noexcept {
  if (out.size() < pqfw::kImageHeaderBytes) {
    return Error::kInvalidLength;
  }
  serialize_prefix(header, out);
  const Result<void> crc = write_be32(out, kHeaderCrcOffset, header.header_crc32c);
  if (crc.is_err()) {
    return crc.error();
  }
  for (usize index = 0U; index < pqfw::kImageSignatureBytes; ++index) {
    out[kHeaderSignatureOffset + index] = header.signature[index];
  }
  return {};
}

Result<SignatureDescriptor> parse_signature_descriptor(
    const std::array<u8, pqfw::kImageSignatureBytes>& field) noexcept {
  const ConstByteSpan bytes(field.data(), field.size());
  const Result<u32> magic = read_be32(bytes, 0U);
  const Result<u32> algorithm = read_be32(bytes, 4U);
  const Result<u32> offset = read_be32(bytes, 8U);
  const Result<u32> length = read_be32(bytes, 12U);
  if (magic.is_err() || algorithm.is_err() || offset.is_err() || length.is_err()) {
    return Error::kInvalidLength;
  }
  if (magic.value() != kSignatureDescriptorMagic) {
    return Error::kInvalidArgument;
  }
  SignatureDescriptor descriptor{};
  descriptor.magic = magic.value();
  descriptor.algorithm = algorithm.value();
  descriptor.signature_offset = offset.value();
  descriptor.signature_length = length.value();
  for (usize index = 0U; index < 5U; ++index) {
    const Result<u32> reserved = read_be32(bytes, 16U + (index * 4U));
    if (reserved.is_err() || reserved.value() != 0U) {
      return Error::kInvalidArgument;
    }
    descriptor.reserved[index] = 0U;
  }
  return descriptor;
}

Result<void> write_signature_descriptor(
    std::array<u8, pqfw::kImageSignatureBytes>& field,
    const SignatureDescriptor& descriptor) noexcept {
  if (descriptor.magic != kSignatureDescriptorMagic) {
    return Error::kInvalidArgument;
  }
  for (usize index = 0U; index < field.size(); ++index) {
    field[index] = 0U;
  }
  ByteSpan bytes(field.data(), field.size());
  Result<void> written = write_be32(bytes, 0U, descriptor.magic);
  if (written.is_err()) {
    return written.error();
  }
  written = write_be32(bytes, 4U, descriptor.algorithm);
  if (written.is_err()) {
    return written.error();
  }
  written = write_be32(bytes, 8U, descriptor.signature_offset);
  if (written.is_err()) {
    return written.error();
  }
  written = write_be32(bytes, 12U, descriptor.signature_length);
  if (written.is_err()) {
    return written.error();
  }
  for (usize index = 0U; index < 5U; ++index) {
    if (descriptor.reserved[index] != 0U) {
      return Error::kInvalidArgument;
    }
  }
  return {};
}

Result<void> validate_image_header(const ImageHeader& header,
                                   u32 expected_sku_mask,
                                   u32 max_image_size) noexcept {
  if (header.magic != kImageMagic) {
    return Error::kInvalidArgument;
  }
  if (header.version != kImageHeaderVersion) {
    return Error::kUnsupported;
  }
  if (!is_known_signature_algorithm(header.sig_algo)) {
    return Error::kUnsupported;
  }
  if (header.image_size == 0U || header.image_size > max_image_size) {
    return Error::kOutOfRange;
  }
  if ((header.target_sku_mask & expected_sku_mask) == 0U) {
    return Error::kPolicyDenied;
  }
  if (compute_header_crc32c(header) != header.header_crc32c) {
    return Error::kCrcMismatch;
  }
  return {};
}

}  // namespace boot
}  // namespace pqfw
