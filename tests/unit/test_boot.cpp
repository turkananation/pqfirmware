#include <array>

#include "pqfw/boot/anti_rollback.hpp"
#include "pqfw/boot/image_header.hpp"
#include "pqfw/boot/image_verifier.hpp"
#include "pqfw/boot/measured_boot.hpp"
#include "sim_host/sim_otp.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Result;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::boot::ImageHeader;
using pqfw::boot::ImageVerifier;
using pqfw::boot::IHashProvider;
using pqfw::boot::ISignatureVerifier;
using pqfw::boot::MeasurementLog;
using pqfw::boot::SignatureAlgorithm;

// Explicitly NON-cryptographic test hash: FNV-1a expanded to 32 bytes. It
// exists only to exercise the plumbing; it makes no cryptographic claim.
class FakeHash final : public IHashProvider {
 public:
  [[nodiscard]] Result<void> hash32(ConstByteSpan data,
                                     ByteSpan digest_out) noexcept override {
    if (digest_out.size() < pqfw::kHashBytes) {
      return pqfw::Error::kInvalidLength;
    }
    u32 state = 0x811C9DC5U;
    for (usize index = 0U; index < data.size(); ++index) {
      state ^= static_cast<u32>(data[index]);
      state *= 0x01000193U;
    }
    for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
      digest_out[index] = static_cast<u8>(
          ((state >> ((index % 4U) * 8U)) & 0xFFU) ^ static_cast<u8>(index));
    }
    return {};
  }
};

class FakeSignature final : public ISignatureVerifier {
 public:
  [[nodiscard]] Result<void> verify(SignatureAlgorithm algorithm,
                                   ConstByteSpan header_prefix,
                                   ConstByteSpan payload,
                                   ConstByteSpan signature) noexcept override {
    static_cast<void>(algorithm);
    static_cast<void>(header_prefix);
    static_cast<void>(payload);
    ++calls;
    if (signature.empty() || signature[0] != 0x5AU) {
      return pqfw::Error::kAuthenticationFailed;
    }
    return {};
  }
  u32 calls = 0U;
};

struct TestImage {
  std::array<u8, 256U + 32U + 4U> bytes;
  usize length;
};

u8 payload_byte(usize index) {
  return static_cast<u8>((index * 7U + 3U) & 0xFFU);
}

ImageHeader make_header(FakeHash& hash, const std::array<u8, 32>& payload,
                        u32 svn, u32 sku, u8 signature_tag) {
  ImageHeader header{};
  header.magic = pqfw::boot::kImageMagic;
  header.version = pqfw::boot::kImageHeaderVersion;
  header.svn = svn;
  header.target_sku_mask = sku;
  header.image_size = static_cast<u32>(payload.size());
  header.sig_algo = static_cast<u32>(SignatureAlgorithm::kMlDsa65);
  const Result<void> hashed = hash.hash32(
      ConstByteSpan(payload.data(), payload.size()),
      ByteSpan(header.image_hash.data(), header.image_hash.size()));
  static_cast<void>(hashed);
  header.signature[0] = signature_tag;
  header.header_crc32c = pqfw::boot::compute_header_crc32c(header);
  return header;
}

bool make_image(TestImage& image, FakeHash& hash, u32 svn, u32 sku,
                u8 signature_tag) {
  std::array<u8, 32> payload{};
  for (usize index = 0U; index < payload.size(); ++index) {
    payload[index] = payload_byte(index);
  }
  const ImageHeader header = make_header(hash, payload, svn, sku, signature_tag);
  const Result<void> serialized = pqfw::boot::serialize_image_header(
      header, ByteSpan(image.bytes.data(), 256U));
  if (serialized.is_err()) {
    return false;
  }
  for (usize index = 0U; index < payload.size(); ++index) {
    image.bytes[256U + index] = payload[index];
  }
  image.length = 256U + payload.size();
  return true;
}

}  // namespace

void test_image_header_roundtrip() {
  FakeHash hash;
  std::array<u8, 32> payload{};
  for (usize index = 0U; index < payload.size(); ++index) {
    payload[index] = payload_byte(index);
  }
  const ImageHeader original = make_header(hash, payload, 7U, 0x3U, 0x5AU);
  PQFW_CHECK(original.header_crc32c == pqfw::boot::compute_header_crc32c(original));

  std::array<u8, 256> bytes{};
  PQFW_CHECK(pqfw::boot::serialize_image_header(
                 original, ByteSpan(bytes.data(), bytes.size()))
                 .is_ok());
  const Result<ImageHeader> parsed =
      pqfw::boot::parse_image_header(ConstByteSpan(bytes.data(), bytes.size()));
  PQFW_CHECK(parsed.is_ok());
  PQFW_CHECK(parsed.value().magic == pqfw::boot::kImageMagic);
  PQFW_CHECK(parsed.value().svn == 7U);
  PQFW_CHECK(parsed.value().target_sku_mask == 0x3U);
  PQFW_CHECK(parsed.value().image_size == static_cast<u32>(payload.size()));
  PQFW_CHECK(parsed.value().signature[0] == 0x5AU);
  PQFW_CHECK(pqfw::boot::validate_image_header(parsed.value(), 0x1U, 1024U).is_ok());
}

void test_image_header_rejections() {
  FakeHash hash;
  std::array<u8, 32> payload{};
  ImageHeader header = make_header(hash, payload, 1U, 0x1U, 0x5AU);
  std::array<u8, 256> bytes{};
  PQFW_CHECK(pqfw::boot::serialize_image_header(
                 header, ByteSpan(bytes.data(), bytes.size()))
                 .is_ok());

  PQFW_CHECK(pqfw::boot::parse_image_header(
                 ConstByteSpan(bytes.data(), 255U))
                 .is_err());

  std::array<u8, 256> bad_magic = bytes;
  bad_magic[0] = 0U;
  PQFW_CHECK(pqfw::boot::parse_image_header(
                 ConstByteSpan(bad_magic.data(), bad_magic.size()))
                 .is_err());

  std::array<u8, 256> bad_crc = bytes;
  bad_crc[pqfw::boot::kHeaderHashOffset] ^= 0xFFU;
  const Result<ImageHeader> parsed_crc = pqfw::boot::parse_image_header(
      ConstByteSpan(bad_crc.data(), bad_crc.size()));
  PQFW_CHECK(parsed_crc.is_ok());
  PQFW_CHECK(pqfw::boot::validate_image_header(parsed_crc.value(), 0x1U, 1024U)
                 .error() == pqfw::Error::kCrcMismatch);

  ImageHeader bad_algo = header;
  bad_algo.sig_algo = 99U;
  bad_algo.header_crc32c = pqfw::boot::compute_header_crc32c(bad_algo);
  PQFW_CHECK(pqfw::boot::validate_image_header(bad_algo, 0x1U, 1024U)
                 .error() == pqfw::Error::kUnsupported);

  ImageHeader bad_version = header;
  bad_version.version = 2U;
  bad_version.header_crc32c = pqfw::boot::compute_header_crc32c(bad_version);
  PQFW_CHECK(pqfw::boot::validate_image_header(bad_version, 0x1U, 1024U)
                 .error() == pqfw::Error::kUnsupported);

  ImageHeader zero_size = header;
  zero_size.image_size = 0U;
  zero_size.header_crc32c = pqfw::boot::compute_header_crc32c(zero_size);
  PQFW_CHECK(pqfw::boot::validate_image_header(zero_size, 0x1U, 1024U)
                 .error() == pqfw::Error::kOutOfRange);

  PQFW_CHECK(pqfw::boot::validate_image_header(header, 0x2U, 1024U)
                 .error() == pqfw::Error::kPolicyDenied);
}

void test_image_verifier_paths() {
  FakeHash hash;
  FakeSignature signature;
  ImageVerifier verifier(hash, signature);
  TestImage image{};
  PQFW_CHECK(make_image(image, hash, 3U, 0x1U, 0x5AU));

  const Result<pqfw::boot::VerifiedImage> verified = verifier.verify(
      ConstByteSpan(image.bytes.data(), image.length), 0x1U);
  PQFW_CHECK(verified.is_ok());
  PQFW_CHECK(verified.value().svn == 3U);
  PQFW_CHECK(verified.value().image_size == 32U);
  PQFW_CHECK(signature.calls == 1U);

  // Corrupted payload -> hash mismatch.
  TestImage corrupt = image;
  corrupt.bytes[256U] ^= 0xFFU;
  PQFW_CHECK(verifier
                 .verify(ConstByteSpan(corrupt.bytes.data(), corrupt.length),
                         0x1U)
                 .error() == pqfw::Error::kIntegrityFailed);

  // Bad signature tag.
  TestImage bad_signature{};
  PQFW_CHECK(make_image(bad_signature, hash, 3U, 0x1U, 0x00U));
  PQFW_CHECK(verifier
                 .verify(ConstByteSpan(bad_signature.bytes.data(),
                                       bad_signature.length),
                         0x1U)
                 .error() == pqfw::Error::kAuthenticationFailed);

  // Trailing bytes.
  TestImage trailing = image;
  trailing.bytes[trailing.length] = 0U;
  PQFW_CHECK(verifier
                 .verify(ConstByteSpan(trailing.bytes.data(),
                                       trailing.length + 1U),
                         0x1U)
                 .is_err());

  // SKU mismatch.
  PQFW_CHECK(verifier
                 .verify(ConstByteSpan(image.bytes.data(), image.length), 0x2U)
                 .error() == pqfw::Error::kPolicyDenied);

  // Truncated.
  PQFW_CHECK(verifier.verify(ConstByteSpan(image.bytes.data(), 128U), 0x1U)
                 .is_err());

  // Stub verifier reports unsupported instead of pretending to verify.
  pqfw::boot::StubSignatureVerifier stub;
  ImageVerifier stub_verifier(hash, stub);
  PQFW_CHECK(stub_verifier
                 .verify(ConstByteSpan(image.bytes.data(), image.length), 0x1U)
                 .error() == pqfw::Error::kUnsupported);
}

void test_anti_rollback_counter() {
  pqfw::bsp::SimOtp otp;
  PQFW_CHECK(otp.burn_word(5U, pqfw::boot::AntiRollback::encode_counter(3U)).is_ok());
  pqfw::boot::AntiRollback counter(otp, 5U);
  PQFW_CHECK(counter.current().error() == pqfw::Error::kNotInitialized);
  PQFW_CHECK(counter.initialize().is_ok());
  PQFW_CHECK(counter.current().value() == 3U);
  PQFW_CHECK(counter.check(3U).is_ok());
  PQFW_CHECK(counter.check(4U).is_ok());
  PQFW_CHECK(counter.check(2U).error() == pqfw::Error::kRollback);
  PQFW_CHECK(counter.commit(3U).is_ok());
  PQFW_CHECK(counter.commit(2U).error() == pqfw::Error::kRollback);
  PQFW_CHECK(counter.commit(5U).is_ok());
  PQFW_CHECK(counter.current().value() == 5U);
  PQFW_CHECK(otp.read_word(5U).value() ==
             pqfw::boot::AntiRollback::encode_counter(5U));
  PQFW_CHECK(counter.check(5U).is_ok());
  PQFW_CHECK(counter.check(4U).error() == pqfw::Error::kRollback);
  PQFW_CHECK(counter.commit(40U).error() == pqfw::Error::kOverflow);

  // Non-thermometer OTP word is rejected as damaged.
  pqfw::bsp::SimOtp damaged;
  PQFW_CHECK(damaged.burn_word(1U, 0x5U).is_ok());  // 0b0101 is not thermometer
  pqfw::boot::AntiRollback broken(damaged, 1U);
  PQFW_CHECK(broken.initialize().error() == pqfw::Error::kIntegrityFailed);
  PQFW_CHECK(broken.is_poisoned());
}

void test_measured_boot_log() {
  FakeHash hash;
  MeasurementLog log;
  PQFW_CHECK(log.count() == 0U);
  const std::array<u8, 4> stage_one{1U, 2U, 3U, 4U};
  const std::array<u8, 2> stage_two{9U, 8U};
  PQFW_CHECK(log
                 .extend(1U, ConstByteSpan(stage_one.data(), stage_one.size()),
                         hash)
                 .is_ok());
  PQFW_CHECK(log
                 .extend(2U, ConstByteSpan(stage_two.data(), stage_two.size()),
                         hash)
                 .is_ok());
  PQFW_CHECK(log.count() == 2U);
  PQFW_CHECK(log.at(0U).stage == 1U);
  PQFW_CHECK(log.at(1U).length == 2U);
  // Stages must strictly increase and capacity is bounded.
  PQFW_CHECK(log
                 .extend(2U, ConstByteSpan(stage_two.data(), stage_two.size()),
                         hash)
                 .error() == pqfw::Error::kInvalidArgument);

  std::array<u8, pqfw::kHashBytes> final{};
  PQFW_CHECK(log.final_digest(hash, ByteSpan(final.data(), final.size())).is_ok());

  // Recompute by hand from the concatenated per-stage digests.
  std::array<u8, 2U * pqfw::kHashBytes> joined{};
  for (usize stage = 0U; stage < 2U; ++stage) {
    for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
      joined[(stage * pqfw::kHashBytes) + index] = log.at(stage).digest[index];
    }
  }
  std::array<u8, pqfw::kHashBytes> expected{};
  PQFW_CHECK(hash
                 .hash32(ConstByteSpan(joined.data(), joined.size()),
                         ByteSpan(expected.data(), expected.size()))
                 .is_ok());
  for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
    PQFW_CHECK(final[index] == expected[index]);
  }

  PQFW_CHECK(log.seal().is_ok());
  PQFW_CHECK(log.sealed());
  PQFW_CHECK(log
                 .extend(3U, ConstByteSpan(stage_two.data(), stage_two.size()),
                         hash)
                 .error() == pqfw::Error::kInvalidState);
}
