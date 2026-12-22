#ifndef PQFW_BOOT_IMAGE_HEADER_HPP
#define PQFW_BOOT_IMAGE_HEADER_HPP

// 256-byte signed firmware image header (architecture specification 8.1).
//
// Byte layout, all 32-bit integers big-endian on the wire:
//   0x00 magic            0x50514657 ("PQFW")
//   0x04 header version
//   0x08 image SVN        (anti-rollback counter)
//   0x0C target SKU mask
//   0x10 image size       (payload bytes after the header)
//   0x14 signature algorithm id
//   0x18 image hash       SHA3-256 of the payload (32 bytes)
//   0x38 header CRC-32C  over bytes 0x00..0x37
//   0x3C signature        196 bytes
//
// The struct layout is asserted against the documented offsets, so a field
// reorder or padding change is a build failure.

#include <array>
#include <cstddef>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace boot {

inline constexpr u32 kImageMagic = 0x50514657U;
inline constexpr u32 kImageHeaderVersion = 1U;
inline constexpr usize kHeaderMagicOffset = 0x00U;
inline constexpr usize kHeaderVersionOffset = 0x04U;
inline constexpr usize kHeaderSvnOffset = 0x08U;
inline constexpr usize kHeaderSkuOffset = 0x0CU;
inline constexpr usize kHeaderImageSizeOffset = 0x10U;
inline constexpr usize kHeaderSigAlgoOffset = 0x14U;
inline constexpr usize kHeaderHashOffset = 0x18U;
inline constexpr usize kHeaderCrcOffset = 0x38U;
inline constexpr usize kHeaderSignatureOffset = 0x3CU;

// The 196-byte signature field carries either an inline signature or, for
// signatures larger than the field (ML-DSA and LMS are), a descriptor that
// points at the detached signature appended after the payload.
inline constexpr u32 kSignatureDescriptorMagic = 0x53494731U;  // "SIG1"
inline constexpr usize kSignatureDescriptorBytes = 36U;

struct SignatureDescriptor {
  u32 magic;
  u32 algorithm;
  u32 signature_offset;  // from the start of the image
  u32 signature_length;
  u32 reserved[5];
};

static_assert(sizeof(SignatureDescriptor) == kSignatureDescriptorBytes,
              "signature descriptor must stay 36 bytes");
static_assert(kSignatureDescriptorBytes <= pqfw::kImageSignatureBytes,
              "signature descriptor must fit the header field");

enum class SignatureAlgorithm : u32 {
  kMlDsa65 = 1,
  kMlDsa87 = 2,
  kLms = 3,   // single-level LMS (RFC 8554)
  kHss = 4,   // multi-level HSS (RFC 8554)
};

constexpr bool is_known_signature_algorithm(u32 value) noexcept {
  return value == static_cast<u32>(SignatureAlgorithm::kMlDsa65) ||
         value == static_cast<u32>(SignatureAlgorithm::kMlDsa87) ||
         value == static_cast<u32>(SignatureAlgorithm::kLms) ||
         value == static_cast<u32>(SignatureAlgorithm::kHss);
}

struct ImageHeader {
  u32 magic;
  u32 version;
  u32 svn;
  u32 target_sku_mask;
  u32 image_size;
  u32 sig_algo;
  std::array<u8, pqfw::kHashBytes> image_hash;
  u32 header_crc32c;
  std::array<u8, pqfw::kImageSignatureBytes> signature;
};

static_assert(sizeof(ImageHeader) == pqfw::kImageHeaderBytes,
              "image header must be exactly 256 bytes");
static_assert(offsetof(ImageHeader, magic) == kHeaderMagicOffset, "magic offset");
static_assert(offsetof(ImageHeader, version) == kHeaderVersionOffset,
              "version offset");
static_assert(offsetof(ImageHeader, svn) == kHeaderSvnOffset, "svn offset");
static_assert(offsetof(ImageHeader, target_sku_mask) == kHeaderSkuOffset,
              "sku offset");
static_assert(offsetof(ImageHeader, image_size) == kHeaderImageSizeOffset,
              "image size offset");
static_assert(offsetof(ImageHeader, sig_algo) == kHeaderSigAlgoOffset,
              "signature algorithm offset");
static_assert(offsetof(ImageHeader, image_hash) == kHeaderHashOffset,
              "image hash offset");
static_assert(offsetof(ImageHeader, header_crc32c) == kHeaderCrcOffset,
              "header CRC offset");
static_assert(offsetof(ImageHeader, signature) == kHeaderSignatureOffset,
              "signature offset");

// CRC-32C over the first 0x38 bytes (everything before the CRC field).
[[nodiscard]] u32 compute_header_crc32c(const ImageHeader& header) noexcept;

// Parses exactly the first 256 bytes of `bytes`. Structural checks only
// (length and magic); use validate_image_header for policy.
[[nodiscard]] Result<ImageHeader> parse_image_header(ConstByteSpan bytes) noexcept;

[[nodiscard]] Result<void> serialize_image_header(const ImageHeader& header,
                                                  ByteSpan out) noexcept;

// Signature-field helpers. The descriptor is serialized big-endian, matching
// the rest of the header, and its reserved words must be zero.
[[nodiscard]] Result<SignatureDescriptor> parse_signature_descriptor(
    const std::array<u8, pqfw::kImageSignatureBytes>& field) noexcept;
[[nodiscard]] Result<void> write_signature_descriptor(
    std::array<u8, pqfw::kImageSignatureBytes>& field,
    const SignatureDescriptor& descriptor) noexcept;

// Checks magic, header version, known signature algorithm, non-zero image
// size within `max_image_size`, SKU mask compatibility, and the header CRC.
[[nodiscard]] Result<void> validate_image_header(const ImageHeader& header,
                                                u32 expected_sku_mask,
                                                u32 max_image_size) noexcept;

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_IMAGE_HEADER_HPP
