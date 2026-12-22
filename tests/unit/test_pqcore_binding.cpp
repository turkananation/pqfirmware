#include <array>

#include "pqcore_host_engine.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/anti_rollback.hpp"
#include "pqfw/boot/image_header.hpp"
#include "pqfw/boot/image_verifier.hpp"
#include "pqfw/boot/pqcore_providers.hpp"
#include "pqfw/core/ct.hpp"
#include "pqfw/core/zeroize.hpp"
#include "pqfw/crypto/cast_runner.hpp"
#include "pqfw/crypto/pct_runner.hpp"
#include "pqfw/crypto/pqcore_backend.hpp"
#include "pqfw/fips/error_latch.hpp"
#include "pqfw/fips/zeroize_controller.hpp"
#include "sim_host/sim_otp.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::abi::PqcoreEngineApi;
using pqfw::abi::PqcoreModule;
using pqfw::boot::ImageHeader;
using pqfw::boot::ImageVerifier;
using pqfw::boot::IHashProvider;
using pqfw::boot::SignatureAlgorithm;
using pqfw::boot::SignatureDescriptor;

// Hash provider that models an unbound engine.
class UnboundHash final : public IHashProvider {
 public:
  [[nodiscard]] pqfw::Result<void> hash32(ConstByteSpan data,
                                         ByteSpan digest_out) noexcept override {
    static_cast<void>(data);
    static_cast<void>(digest_out);
    return pqfw::Error::kNotInitialized;
  }
};

#if defined(PQFW_HAVE_PQCORE)

constexpr usize kPayloadBytes = 64U;
constexpr usize kMldsa65SignatureBytes =
    static_cast<usize>(pqfw::abi::kPqcoreMldsa65SignatureBytes);
constexpr usize kImageCapacity = 4096U;

bool generate_keypair(const PqcoreEngineApi& api, PqcoreModule module,
                      std::array<u8, 1952U>& public_key,
                      std::array<u8, 4032U>& secret_key) noexcept {
  if (api.mldsa65_keygen == nullptr) {
    return false;
  }
  pqfw::abi::PqcoreServiceOutput service{};
  const pqfw::abi::PqcoreError error = api.mldsa65_keygen(
      module,
      pqfw::abi::PqcoreBuffer{public_key.data(),
                              static_cast<u32>(public_key.size()), 0U},
      pqfw::abi::PqcoreBuffer{secret_key.data(),
                              static_cast<u32>(secret_key.size()), 0U},
      &service);
  return error.code == pqfw::abi::kPqcoreOk;
}

enum class ImageHashAlgorithm : u8 { kSha3_256 = 0, kSha256 = 1 };

bool build_image(const PqcoreEngineApi& api, PqcoreModule module,
                 const std::array<u8, 1952U>& public_key,
                 const std::array<u8, 4032U>& secret_key, u32 svn, u32 sku,
                 std::array<u8, kImageCapacity>& image, usize& length,
                 ImageHashAlgorithm hash_algorithm =
                     ImageHashAlgorithm::kSha3_256) noexcept {
  static_cast<void>(public_key);
  const auto hash_fn = (hash_algorithm == ImageHashAlgorithm::kSha3_256)
                           ? api.module_sha3_256
                           : api.module_sha256;
  if (hash_fn == nullptr || api.mldsa65_sign == nullptr) {
    return false;
  }
  std::array<u8, kPayloadBytes> payload{};
  for (usize index = 0U; index < payload.size(); ++index) {
    payload[index] = static_cast<u8>((index * 7U + 3U) & 0xFFU);
  }

  ImageHeader header{};
  header.magic = pqfw::boot::kImageMagic;
  header.version = pqfw::boot::kImageHeaderVersion;
  header.svn = svn;
  header.target_sku_mask = sku;
  header.image_size = static_cast<u32>(kPayloadBytes);
  header.sig_algo = static_cast<u32>(SignatureAlgorithm::kMlDsa65);

  pqfw::abi::PqcoreServiceOutput service{};
  const pqfw::abi::PqcoreError hash = hash_fn(
      module, payload.data(), static_cast<u32>(payload.size()),
      header.image_hash.data(), &service);
  if (hash.code != pqfw::abi::kPqcoreOk) {
    return false;
  }

  SignatureDescriptor descriptor{};
  descriptor.magic = pqfw::boot::kSignatureDescriptorMagic;
  descriptor.algorithm = header.sig_algo;
  descriptor.signature_offset =
      static_cast<u32>(pqfw::kImageHeaderBytes + kPayloadBytes);
  descriptor.signature_length = static_cast<u32>(kMldsa65SignatureBytes);
  if (pqfw::boot::write_signature_descriptor(header.signature, descriptor).is_err()) {
    return false;
  }
  header.header_crc32c = pqfw::boot::compute_header_crc32c(header);

  if (pqfw::boot::serialize_image_header(
          header, ByteSpan(image.data(), pqfw::kImageHeaderBytes))
          .is_err()) {
    return false;
  }
  for (usize index = 0U; index < payload.size(); ++index) {
    image[pqfw::kImageHeaderBytes + index] = payload[index];
  }

  const pqfw::abi::PqcoreConstBuffer sk{
      secret_key.data(), static_cast<u32>(secret_key.size()), 0U};
  const pqfw::abi::PqcoreConstBuffer message{
      payload.data(), static_cast<u32>(payload.size()), 0U};
  const pqfw::abi::PqcoreConstBuffer context{
      image.data(), static_cast<u32>(pqfw::boot::kHeaderCrcOffset), 0U};
  pqfw::abi::PqcoreBuffer signature_out{
      &image[pqfw::kImageHeaderBytes + kPayloadBytes],
      static_cast<u32>(kMldsa65SignatureBytes), 0U};
  const pqfw::abi::PqcoreError signed_image =
      api.mldsa65_sign(module, sk, message, context, signature_out, &service);
  if (signed_image.code != pqfw::abi::kPqcoreOk) {
    return false;
  }
  length = pqfw::kImageHeaderBytes + kPayloadBytes + kMldsa65SignatureBytes;
  return true;
}

pqfw::Result<pqfw::boot::VerifiedImage> verify(
    const PqcoreEngineApi& api, PqcoreModule module,
    const std::array<u8, 1952U>& public_key,
    const std::array<u8, kImageCapacity>& image, usize length) noexcept {
  pqfw::boot::PqcoreHashProvider hash(api, module);
  pqfw::boot::PqcoreSignatureVerifier signature(
      api, module, ConstByteSpan(public_key.data(), public_key.size()));
  ImageVerifier verifier(hash, signature);
  return verifier.verify(ConstByteSpan(image.data(), length), 0x1U);
}

#endif  // PQFW_HAVE_PQCORE

}  // namespace

void test_pqcore_binding_fail_closed() {
  // An empty engine table must refuse every bound entry point.
  PqcoreEngineApi empty{};
  PQFW_CHECK(pqfw::crypto::CastRunner::run_engine(empty, 0U).error() ==
             pqfw::Error::kNotInitialized);
  PQFW_CHECK(pqfw::crypto::PctRunner::run_engine(
                 empty, 0U, pqfw::crypto::PctAlgorithm::kMlDsa65)
                 .error() == pqfw::Error::kNotInitialized);

  // The generic crypto service keeps refusing services it cannot bind.
  pqfw::crypto::StubCryptoBackend stub;
  pqfw::crypto::CryptoService service(stub);
  const std::array<u8, 1U> one{1U};
  std::array<u8, 32U> out{};
  PQFW_CHECK(service
                 .execute(pqfw::crypto::ServiceId::kSha256,
                          ConstByteSpan(one.data(), one.size()),
                          ByteSpan(out.data(), out.size()))
                 .error() == pqfw::Error::kUnsupported);

  // The image path fails closed with no hash and no signature engine. The
  // header itself is structurally valid, so the refusal comes from the
  // unbound pqcore provider, not from header parsing.
  UnboundHash hash;
  pqfw::boot::StubSignatureVerifier signature;
  ImageVerifier verifier(hash, signature);
  ImageHeader header{};
  header.magic = pqfw::boot::kImageMagic;
  header.version = pqfw::boot::kImageHeaderVersion;
  header.svn = 1U;
  header.target_sku_mask = 0x1U;
  header.image_size = 1U;
  header.sig_algo = static_cast<u32>(SignatureAlgorithm::kMlDsa65);
  header.header_crc32c = pqfw::boot::compute_header_crc32c(header);
  std::array<u8, pqfw::kImageHeaderBytes + 1U> image{};
  PQFW_CHECK(pqfw::boot::serialize_image_header(
                 header, ByteSpan(image.data(), pqfw::kImageHeaderBytes))
                 .is_ok());
  image[pqfw::kImageHeaderBytes] = 0U;
  PQFW_CHECK(verifier
                 .verify(ConstByteSpan(image.data(), image.size()), 0x1U)
                 .error() == pqfw::Error::kNotInitialized);

#if !defined(PQFW_HAVE_PQCORE)
  PQFW_CHECK(!pqfw::test::host_engine_available());
  PQFW_CHECK(pqfw::test::host_engine_api() == nullptr);
#endif
}

void test_pqcore_image_boot() {
#if defined(PQFW_HAVE_PQCORE)
  PQFW_CHECK(pqfw::test::host_engine_init().is_ok());
  PQFW_CHECK(pqfw::test::host_engine_available());
  const PqcoreEngineApi* api = pqfw::test::host_engine_api();
  const PqcoreModule module = pqfw::test::host_engine_module();
  PQFW_CHECK(api != nullptr);
  PQFW_CHECK(module != 0U);
  if (api == nullptr) {
    return;
  }

  std::array<u8, 1952U> public_key{};
  std::array<u8, 4032U> secret_key{};
  PQFW_CHECK(generate_keypair(*api, module, public_key, secret_key));

  std::array<u8, kImageCapacity> image{};
  usize length = 0U;
  PQFW_CHECK(build_image(*api, module, public_key, secret_key, 3U, 0x1U, image,
                         length));

  // A correctly signed image boots.
  const pqfw::Result<pqfw::boot::VerifiedImage> verified =
      verify(*api, module, public_key, image, length);
  PQFW_CHECK(verified.is_ok());
  PQFW_CHECK(verified.value().svn == 3U);
  PQFW_CHECK(verified.value().algorithm == SignatureAlgorithm::kMlDsa65);

  // An image hashed with SHA-256 is rejected: the image path is SHA3-256.
  std::array<u8, kImageCapacity> sha256_image{};
  usize sha256_length = 0U;
  PQFW_CHECK(build_image(*api, module, public_key, secret_key, 3U, 0x1U,
                         sha256_image, sha256_length,
                         ImageHashAlgorithm::kSha256));
  PQFW_CHECK(verify(*api, module, public_key, sha256_image, sha256_length).error() ==
             pqfw::Error::kIntegrityFailed);

  // A corrupted payload is rejected by the pqcore hash comparison.
  std::array<u8, kImageCapacity> corrupt_payload = image;
  corrupt_payload[pqfw::kImageHeaderBytes] ^= 0xFFU;
  PQFW_CHECK(verify(*api, module, public_key, corrupt_payload, length).error() ==
             pqfw::Error::kIntegrityFailed);

  // A corrupted signature is rejected by pqcore's ML-DSA verify.
  std::array<u8, kImageCapacity> corrupt_signature = image;
  corrupt_signature[pqfw::kImageHeaderBytes + kPayloadBytes] ^= 0xFFU;
  PQFW_CHECK(verify(*api, module, public_key, corrupt_signature, length).error() ==
             pqfw::Error::kAuthenticationFailed);

  // A header claiming a detached signature that is not there is malformed.
  std::array<u8, kImageCapacity> truncated = image;
  PQFW_CHECK(verify(*api, module, public_key, truncated, length - 1U).is_err());

  // Wrong SVN: the anti-rollback counter is ahead of the image.
  pqfw::bsp::SimOtp otp;
  constexpr u32 kSvnWord = 3U;
  PQFW_CHECK(otp.burn_word(kSvnWord,
                           pqfw::boot::AntiRollback::encode_counter(5U))
                 .is_ok());
  pqfw::boot::AntiRollback counter(otp, kSvnWord);
  PQFW_CHECK(counter.initialize().is_ok());
  PQFW_CHECK(counter.check(verified.value().svn).error() == pqfw::Error::kRollback);
  PQFW_CHECK(counter.check(6U).is_ok());
  PQFW_CHECK(counter.commit(6U).is_ok());
  PQFW_CHECK(counter.current().value() == 6U);
  PQFW_CHECK(counter.check(3U).error() == pqfw::Error::kRollback);

  // A bound engine missing the verify entry point fails closed.
  PqcoreEngineApi no_verify = *api;
  no_verify.mldsa65_verify = nullptr;
  pqfw::boot::PqcoreHashProvider hash(*api, module);
  pqfw::boot::PqcoreSignatureVerifier signature(
      no_verify, module, ConstByteSpan(public_key.data(), public_key.size()));
  ImageVerifier unbound(hash, signature);
  PQFW_CHECK(unbound
                 .verify(ConstByteSpan(image.data(), length), 0x1U)
                 .error() == pqfw::Error::kNotInitialized);

  pqfw::secure_zeroize_array(secret_key.data(), secret_key.size());
#endif
}

void test_pqcore_pct_and_cast() {
#if defined(PQFW_HAVE_PQCORE)
  PQFW_CHECK(pqfw::test::host_engine_init().is_ok());
  const PqcoreEngineApi* api = pqfw::test::host_engine_api();
  const PqcoreModule module = pqfw::test::host_engine_module();
  if (api == nullptr) {
    return;
  }

  // CAST: pqcore self tests on a fresh module in the self-testing state.
  const pqfw::Result<PqcoreModule> cast_module =
      pqfw::test::host_engine_create_self_test_module();
  PQFW_CHECK(cast_module.is_ok());
  if (cast_module.is_ok()) {
    PQFW_CHECK(pqfw::crypto::CastRunner::run_engine(*api, cast_module.value())
                   .is_ok());
    PQFW_CHECK(
        pqfw::test::host_engine_destroy_module(cast_module.value()).is_ok());
  }

  // PCT: real keygen/sign/verify and keygen/encaps/decaps pairs.
  PQFW_CHECK(pqfw::crypto::PctRunner::run_engine(
                 *api, module, pqfw::crypto::PctAlgorithm::kMlDsa65)
                 .is_ok());
  PQFW_CHECK(pqfw::crypto::PctRunner::run_engine(
                 *api, module, pqfw::crypto::PctAlgorithm::kMlKem768)
                 .is_ok());
  PQFW_CHECK(pqfw::crypto::PctRunner::run_engine(
                 *api, module, pqfw::crypto::PctAlgorithm::kMlDsa87)
                 .is_ok());

  // An induced PCT mismatch is a fatal self-test failure: latch, refuse to
  // clear, zeroize, then allow the clear.
  PQFW_CHECK(pqfw::crypto::PctRunner::run_engine(
                 *api, module, pqfw::crypto::PctAlgorithm::kMlDsa65, true)
                 .error() == pqfw::Error::kSelfTestFailed);
  PQFW_CHECK(pqfw::crypto::PctRunner::run_engine(
                 *api, module, pqfw::crypto::PctAlgorithm::kMlDsa87, true)
                 .error() == pqfw::Error::kSelfTestFailed);
  pqfw::fips::ErrorLatch latch;
  pqfw::fips::ZeroizeController zeroize;
  std::array<u8, 32U> csp{};
  for (usize index = 0U; index < csp.size(); ++index) {
    csp[index] = static_cast<u8>(0xA5U ^ index);
  }
  PQFW_CHECK(zeroize.add_region(csp.data(), csp.size(), 1U).is_ok());
  latch.latch(pqfw::fips::ErrorCode::kSelfTest);
  PQFW_CHECK(latch.is_latched());
  PQFW_CHECK(latch.requires_zeroize());
  PQFW_CHECK(latch.clear(false).is_err());
  PQFW_CHECK(zeroize.zeroize_all().is_ok());
  PQFW_CHECK(zeroize.is_zeroized());
  PQFW_CHECK(latch.clear(zeroize.is_zeroized()).is_ok());
  PQFW_CHECK(!latch.is_latched());

  // The generic crypto service against the real engine.
  pqfw::crypto::PqcoreCryptoBackend backend(*api, module);
  pqfw::crypto::CryptoService service(backend);
  const std::array<u8, 3U> abc{'a', 'b', 'c'};
  std::array<u8, 32U> digest{};
  const pqfw::Result<pqfw::crypto::CryptoOutcome> hashed = service.execute(
      pqfw::crypto::ServiceId::kSha256,
      ConstByteSpan(abc.data(), abc.size()),
      ByteSpan(digest.data(), digest.size()));
  PQFW_CHECK(hashed.is_ok());
  PQFW_CHECK(hashed.value().written == 32U);
  constexpr u8 kSha256Abc[32] = {
      0xBAU, 0x78U, 0x16U, 0xBFU, 0x8FU, 0x01U, 0xCFU, 0xEAU,
      0x41U, 0x41U, 0x40U, 0xDEU, 0x5DU, 0xAEU, 0x22U, 0x23U,
      0xB0U, 0x03U, 0x61U, 0xA3U, 0x96U, 0x17U, 0x7AU, 0x9CU,
      0xB4U, 0x10U, 0xFFU, 0x61U, 0xF2U, 0x00U, 0x15U, 0xADU};
  PQFW_CHECK(pqfw::ct_equal_bytes(digest.data(), kSha256Abc, sizeof(kSha256Abc)));

  // The image hash path uses SHA3-256; the SHA-256 service stays available.
  std::array<u8, 32U> sha3_digest{};
  const pqfw::Result<pqfw::crypto::CryptoOutcome> sha3 = service.execute(
      pqfw::crypto::ServiceId::kSha3_256,
      ConstByteSpan(abc.data(), abc.size()),
      ByteSpan(sha3_digest.data(), sha3_digest.size()));
  PQFW_CHECK(sha3.is_ok());
  constexpr u8 kSha3_256Abc[32] = {
      0x3AU, 0x98U, 0x5DU, 0xA7U, 0x4FU, 0xE2U, 0x25U, 0xB2U,
      0x04U, 0x5CU, 0x17U, 0x2DU, 0x6BU, 0xD3U, 0x90U, 0xBDU,
      0x85U, 0x5FU, 0x08U, 0x6EU, 0x3EU, 0x9DU, 0x52U, 0x5BU,
      0x46U, 0xBFU, 0xE2U, 0x45U, 0x11U, 0x43U, 0x15U, 0x32U};
  PQFW_CHECK(pqfw::ct_equal_bytes(sha3_digest.data(), kSha3_256Abc,
                                  sizeof(kSha3_256Abc)));

  std::array<u8, 16U> random{};
  const pqfw::Result<pqfw::crypto::CryptoOutcome> drawn = service.execute(
      pqfw::crypto::ServiceId::kRandomBytes, ConstByteSpan(),
      ByteSpan(random.data(), random.size()));
  PQFW_CHECK(drawn.is_ok());
  PQFW_CHECK(drawn.value().written == 16U);

  PQFW_CHECK(service
                 .execute(pqfw::crypto::ServiceId::kMlDsa65Sign,
                          ConstByteSpan(abc.data(), abc.size()),
                          ByteSpan(digest.data(), digest.size()))
                 .error() == pqfw::Error::kUnsupported);
#endif
}

namespace {

struct FakeLmsEngine {
  static inline u32 lms_calls = 0U;
  static inline u32 hss_calls = 0U;
  static inline u32 levels_calls = 0U;
  static inline u32 last_message_length = 0U;
  static inline u8 last_message[96] = {};

  static void capture(const pqfw::abi::PqcoreConstBuffer& message) noexcept {
    last_message_length = message.len;
    const u32 count = (message.len < sizeof(last_message))
                          ? message.len
                          : static_cast<u32>(sizeof(last_message));
    for (u32 index = 0U; index < count; ++index) {
      last_message[index] = message.data[index];
    }
  }

  static pqfw::abi::PqcoreError lms(pqfw::abi::PqcoreModule module,
                                    pqfw::abi::PqcoreConstBuffer public_key,
                                    pqfw::abi::PqcoreConstBuffer message,
                                    pqfw::abi::PqcoreConstBuffer signature,
                                    pqfw::abi::PqcoreServiceOutput* service_out) noexcept {
    static_cast<void>(module);
    static_cast<void>(public_key);
    capture(message);
    static_cast<void>(signature);
    ++lms_calls;
    service_out->indicator = 0U;
    service_out->written = 0U;
    return pqfw::abi::PqcoreError{0, 0U};
  }

  static pqfw::abi::PqcoreError hss(pqfw::abi::PqcoreModule module,
                                    pqfw::abi::PqcoreConstBuffer public_key,
                                    pqfw::abi::PqcoreConstBuffer message,
                                    pqfw::abi::PqcoreConstBuffer signature,
                                    pqfw::abi::PqcoreServiceOutput* service_out) noexcept {
    static_cast<void>(module);
    static_cast<void>(public_key);
    static_cast<void>(message);
    static_cast<void>(signature);
    ++hss_calls;
    service_out->indicator = 0U;
    service_out->written = 0U;
    return pqfw::abi::PqcoreError{0, 0U};
  }

  static pqfw::abi::PqcoreError levels(const u8* public_key, u32 length,
                                       u32* levels_out) noexcept {
    static_cast<void>(public_key);
    static_cast<void>(length);
    ++levels_calls;
    *levels_out = 1U;
    return pqfw::abi::PqcoreError{0, 0U};
  }
};

}  // namespace

void test_pqcore_lms_routing() {
  // A fake engine proves the provider routes each algorithm to its own
  // entry point and never falls back to another one.
  PqcoreEngineApi fake{};
  fake.lms_verify = &FakeLmsEngine::lms;
  fake.hss_verify = &FakeLmsEngine::hss;
  fake.hss_public_key_levels = &FakeLmsEngine::levels;

  std::array<u8, 56U> public_key{};
  std::array<u8, 64U> prefix{};
  std::array<u8, 32U> payload{};
  std::array<u8, 128U> signature{};
  const ConstByteSpan prefix_span(prefix.data(), prefix.size());
  const ConstByteSpan payload_span(payload.data(), payload.size());
  const ConstByteSpan signature_span(signature.data(), signature.size());

  pqfw::boot::PqcoreSignatureVerifier verifier(
      fake, 0U, ConstByteSpan(public_key.data(), public_key.size()));
  PQFW_CHECK(verifier
                 .verify(SignatureAlgorithm::kLms, prefix_span, payload_span,
                         signature_span)
                 .is_ok());
  PQFW_CHECK(FakeLmsEngine::lms_calls == 1U);
  PQFW_CHECK(FakeLmsEngine::hss_calls == 0U);
  // LMS has no context parameter, so the provider must stage the header
  // prefix immediately before the payload.
  PQFW_CHECK(FakeLmsEngine::last_message_length ==
             static_cast<u32>(prefix.size() + payload.size()));
  PQFW_CHECK(FakeLmsEngine::last_message[0] == prefix[0]);
  PQFW_CHECK(FakeLmsEngine::last_message[prefix.size()] == payload[0]);

  PQFW_CHECK(verifier
                 .verify(SignatureAlgorithm::kHss, prefix_span, payload_span,
                         signature_span)
                 .is_ok());
  PQFW_CHECK(FakeLmsEngine::hss_calls == 1U);
  PQFW_CHECK(FakeLmsEngine::levels_calls == 1U);
  PQFW_CHECK(verifier.last_indicator() == 0U);

  // Removing the binding fails closed instead of reusing the other one.
  fake.lms_verify = nullptr;
  PQFW_CHECK(verifier
                 .verify(SignatureAlgorithm::kLms, prefix_span, payload_span,
                         signature_span)
                 .error() == pqfw::Error::kNotInitialized);
  PQFW_CHECK(FakeLmsEngine::lms_calls == 1U);
}
