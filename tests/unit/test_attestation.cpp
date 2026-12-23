// Signed measured-boot quote tests.
//
// Structural tests use a deterministic fake hash/signer to prove the plumbing
// and every rejection path; they are NOT cryptography and say so. When the
// suite is linked against real PQCore (PQFW_HAVE_PQCORE), the quote is signed
// with a real ML-DSA-65 key generated and used through the pqcore C ABI and
// verified with the real ML-DSA-65 verifier - that is the security evidence.

#include <array>

#include "pqcore_host_engine.hpp"
#include "pqfw/app/attestation_service.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/boot/attestation.hpp"
#include "pqfw/boot/measured_boot.hpp"
#include "pqfw/boot/pqcore_providers.hpp"
#include "pqfw/core/zeroize.hpp"
#include "pqfw/protocol/command_router.hpp"
#include "pqfw/protocol/frame_codec.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::usize;
using pqfw::u32;
using pqfw::u8;

class FakeHash final : public pqfw::boot::IHashProvider {
 public:
  pqfw::Result<void> hash32(ConstByteSpan data,
                            ByteSpan digest_out) noexcept override {
    if (digest_out.size() < pqfw::kHashBytes) {
      return pqfw::Error::kInvalidLength;
    }
    for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
      digest_out[index] = static_cast<u8>(0x5AU ^ index);
    }
    for (usize index = 0U; index < data.size(); ++index) {
      digest_out[index % pqfw::kHashBytes] ^= data[index];
    }
    return {};
  }
};

// Deterministic non-cryptographic "signature": length-prefixed FNV-style tag.
// Only the plumbing is under test here.
class FakeSigner final : public pqfw::boot::ISignatureSigner {
 public:
  explicit FakeSigner(pqfw::boot::SignatureAlgorithm algorithm) noexcept
      : algorithm_(algorithm) {}
  [[nodiscard]] pqfw::boot::SignatureAlgorithm algorithm() const noexcept override {
    return algorithm_;
  }
  [[nodiscard]] pqfw::Result<u32> sign(ConstByteSpan message,
                                      ByteSpan signature_out) noexcept override {
    if (signature_out.size() < 8U) {
      return pqfw::Error::kInvalidLength;
    }
    u32 tag = 0x811C9DC5U;
    for (usize index = 0U; index < message.size(); ++index) {
      tag = (tag ^ message[index]) * 0x01000193U;
    }
    pqfw::write_be32(signature_out.data(), tag);
    pqfw::write_be32(signature_out.data() + 4U, ~tag);
    return 8U;
  }

 private:
  pqfw::boot::SignatureAlgorithm algorithm_;
};

pqfw::Result<void> fake_verify(void* context, u32 algorithm,
                               ConstByteSpan message,
                               ConstByteSpan signature) noexcept {
  auto* expected_algorithm = static_cast<u32*>(context);
  if (algorithm != *expected_algorithm) {
    return pqfw::Error::kUnsupported;
  }
  if (signature.size() != 8U) {
    return pqfw::Error::kInvalidLength;
  }
  u32 tag = 0x811C9DC5U;
  for (usize index = 0U; index < message.size(); ++index) {
    tag = (tag ^ message[index]) * 0x01000193U;
  }
  if (pqfw::read_be32(signature.data()) != tag ||
      pqfw::read_be32(signature.data() + 4U) != ~tag) {
    return pqfw::Error::kAuthenticationFailed;
  }
  return {};
}

constexpr std::array<u8, pqfw::boot::kQuoteNonceBytes> kNonce = [] {
  std::array<u8, pqfw::boot::kQuoteNonceBytes> nonce{};
  for (usize index = 0U; index < nonce.size(); ++index) {
    nonce[index] = static_cast<u8>(index);
  }
  return nonce;
}();

void extend_sealed_log(pqfw::boot::MeasurementLog& log, FakeHash& hash) {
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
  PQFW_CHECK(log.seal().is_ok());
}

}  // namespace

void test_attestation_quote() {
  FakeHash hash;
  FakeSigner signer(pqfw::boot::SignatureAlgorithm::kLms);
  std::array<u8, pqfw::boot::kMaxQuoteBytes> quote{};

  // An unsealed (or empty) log never produces a quote.
  pqfw::boot::MeasurementLog open_log;
  const std::array<u8, 4> measurement{1U, 2U, 3U, 4U};
  PQFW_CHECK(open_log
                 .extend(1U,
                         ConstByteSpan(measurement.data(), measurement.size()),
                         hash)
                 .is_ok());
  PQFW_CHECK(pqfw::boot::sign_quote(open_log, ConstByteSpan(kNonce.data(), kNonce.size()),
                                   7U, hash, signer,
                                   ByteSpan(quote.data(), quote.size()))
                 .error() == pqfw::Error::kInvalidState);

  pqfw::boot::MeasurementLog log;
  extend_sealed_log(log, hash);

  // Nonce length is enforced.
  PQFW_CHECK(pqfw::boot::sign_quote(
                 log, ConstByteSpan(kNonce.data(), kNonce.size() - 1U), 7U,
                 hash, signer, ByteSpan(quote.data(), quote.size()))
                 .error() == pqfw::Error::kInvalidLength);
  // Output space must hold the body plus room for a signature.
  PQFW_CHECK(pqfw::boot::sign_quote(
                 log, ConstByteSpan(kNonce.data(), kNonce.size()), 7U, hash,
                 signer,
                 ByteSpan(quote.data(), pqfw::boot::kQuoteBodyBytes - 1U))
                 .error() == pqfw::Error::kInvalidLength);

  const pqfw::Result<usize> signed_quote = pqfw::boot::sign_quote(
      log, ConstByteSpan(kNonce.data(), kNonce.size()), 7U, hash, signer,
      ByteSpan(quote.data(), quote.size()));
  PQFW_CHECK(signed_quote.is_ok());
  if (!signed_quote.is_ok()) {
    return;
  }
  PQFW_CHECK(signed_quote.value() == pqfw::boot::kQuoteBodyBytes + 8U);

  const ConstByteSpan quote_span(quote.data(), signed_quote.value());
  const pqfw::Result<pqfw::boot::QuoteBody> decoded =
      pqfw::boot::decode_quote_body(quote_span.first(pqfw::boot::kQuoteBodyBytes).value());
  PQFW_CHECK(decoded.is_ok());
  if (!decoded.is_ok()) {
    return;
  }
  PQFW_CHECK(decoded.value().version == pqfw::boot::kQuoteVersion);
  PQFW_CHECK(decoded.value().svn == 7U);
  PQFW_CHECK(decoded.value().stage_count == 2U);
  PQFW_CHECK(decoded.value().algorithm ==
             static_cast<u32>(pqfw::boot::SignatureAlgorithm::kLms));
  PQFW_CHECK(decoded.value().nonce == kNonce);

  u32 expected_algorithm =
      static_cast<u32>(pqfw::boot::SignatureAlgorithm::kLms);
  PQFW_CHECK(pqfw::boot::verify_quote(quote_span, 7U,
                                     ConstByteSpan(kNonce.data(), kNonce.size()),
                                     &fake_verify, &expected_algorithm)
                 .is_ok());
  // A different challenger nonce is a replay.
  std::array<u8, pqfw::boot::kQuoteNonceBytes> other_nonce = kNonce;
  other_nonce[0] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_quote(
                 quote_span, 7U, ConstByteSpan(other_nonce.data(), other_nonce.size()),
                 &fake_verify, &expected_algorithm)
                 .error() == pqfw::Error::kReplay);
  // An older SVN is a rollback.
  PQFW_CHECK(pqfw::boot::verify_quote(quote_span, 6U,
                                     ConstByteSpan(kNonce.data(), kNonce.size()),
                                     &fake_verify, &expected_algorithm)
                 .error() == pqfw::Error::kRollback);
  // No verifier is a fail-closed configuration error.
  PQFW_CHECK(pqfw::boot::verify_quote(quote_span, 7U,
                                     ConstByteSpan(kNonce.data(), kNonce.size()),
                                     nullptr, nullptr)
                 .error() == pqfw::Error::kNotInitialized);
  // Truncated to just the body: no signature.
  PQFW_CHECK(pqfw::boot::verify_quote(
                 quote_span.first(pqfw::boot::kQuoteBodyBytes).value(), 7U,
                 ConstByteSpan(kNonce.data(), kNonce.size()), &fake_verify,
                 &expected_algorithm)
                 .error() == pqfw::Error::kInvalidLength);
  // Tampered measurement digest fails the signature.
  std::array<u8, pqfw::boot::kMaxQuoteBytes> tampered = quote;
  tampered[pqfw::boot::kQuoteBodyBytes - 1U] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_quote(
                 ConstByteSpan(tampered.data(), signed_quote.value()), 7U,
                 ConstByteSpan(kNonce.data(), kNonce.size()), &fake_verify,
                 &expected_algorithm)
                 .error() == pqfw::Error::kAuthenticationFailed);
  // Tampered signature fails too.
  tampered = quote;
  tampered[pqfw::boot::kQuoteBodyBytes] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_quote(
                 ConstByteSpan(tampered.data(), signed_quote.value()), 7U,
                 ConstByteSpan(kNonce.data(), kNonce.size()), &fake_verify,
                 &expected_algorithm)
                 .error() == pqfw::Error::kAuthenticationFailed);

  // Transport: a framed request goes through the command router and the
  // response frame carries a verifiable quote.
  pqfw::app::AttestationService service;
  PQFW_CHECK(service.bind(log, signer, hash, 7U).is_ok());
  PQFW_CHECK(service.bind(log, signer, hash, 7U).error() ==
             pqfw::Error::kInvalidState);
  pqfw::protocol::CommandRouter router;
  PQFW_CHECK(pqfw::app::register_attestation_command(router, service).is_ok());
  PQFW_CHECK(pqfw::app::register_attestation_command(router, service).error() ==
             pqfw::Error::kInvalidArgument);  // duplicate id

  std::array<u8, pqfw::kMaxFrameBytes> request_frame{};
  std::array<u8, pqfw::kMaxFrameBytes> response_frame{};
  std::array<u8, 2U + pqfw::boot::kQuoteNonceBytes> request_payload{};
  pqfw::write_be16(request_payload.data(), pqfw::app::kCommandAttestQuote);
  for (usize index = 0U; index < kNonce.size(); ++index) {
    request_payload[2U + index] = kNonce[index];
  }
  const pqfw::Result<usize> request_length = pqfw::protocol::FrameCodec::encode(
      pqfw::protocol::FrameView{
          pqfw::protocol::FrameKind::kRequest, 11U,
          ConstByteSpan(request_payload.data(), request_payload.size())},
      ByteSpan(request_frame.data(), request_frame.size()));
  PQFW_CHECK(request_length.is_ok());
  const pqfw::Result<usize> response_length = router.process(
      ConstByteSpan(request_frame.data(), request_length.value()),
      ByteSpan(response_frame.data(), response_frame.size()));
  PQFW_CHECK(response_length.is_ok());
  PQFW_CHECK(router.dispatched() == 1U);
  const pqfw::Result<pqfw::protocol::FrameView> response =
      pqfw::protocol::FrameCodec::decode(
          ConstByteSpan(response_frame.data(), response_length.value()));
  PQFW_CHECK(response.is_ok());
  if (response.is_ok()) {
    PQFW_CHECK(response.value().kind == pqfw::protocol::FrameKind::kResponse);
    PQFW_CHECK(response.value().sequence == 11U);
    PQFW_CHECK(pqfw::boot::verify_quote(
                   response.value().payload, 7U,
                   ConstByteSpan(kNonce.data(), kNonce.size()), &fake_verify,
                   &expected_algorithm)
                   .is_ok());
  }
  // A second quote is refused by the one-per-boot latch.
  PQFW_CHECK(router.process(
                 ConstByteSpan(request_frame.data(), request_length.value()),
                 ByteSpan(response_frame.data(), response_frame.size()))
                 .error() == pqfw::Error::kBusy);
  // A short nonce is rejected before any signing.
  const std::array<u8, 2U + 4U> short_payload{
      static_cast<u8>(pqfw::app::kCommandAttestQuote >> 8U),
      static_cast<u8>(pqfw::app::kCommandAttestQuote & 0xFFU), 1U, 2U, 3U, 4U};
  const pqfw::Result<usize> short_frame = pqfw::protocol::FrameCodec::encode(
      pqfw::protocol::FrameView{
          pqfw::protocol::FrameKind::kRequest, 12U,
          ConstByteSpan(short_payload.data(), short_payload.size())},
      ByteSpan(request_frame.data(), request_frame.size()));
  PQFW_CHECK(short_frame.is_ok());
  pqfw::boot::MeasurementLog second_log;
  extend_sealed_log(second_log, hash);
  pqfw::app::AttestationService short_service;
  PQFW_CHECK(short_service.bind(second_log, signer, hash, 7U).is_ok());
  pqfw::protocol::CommandRouter short_router;
  PQFW_CHECK(
      pqfw::app::register_attestation_command(short_router, short_service).is_ok());
  PQFW_CHECK(short_router
                 .process(ConstByteSpan(request_frame.data(), short_frame.value()),
                          ByteSpan(response_frame.data(), response_frame.size()))
                 .error() == pqfw::Error::kInvalidLength);
}

#if defined(PQFW_HAVE_PQCORE)
namespace {

struct MlDsaVerifyContext {
  const pqfw::abi::PqcoreEngineApi* api;
  pqfw::abi::PqcoreModule module;
  std::array<u8, pqfw::abi::kPqcoreMldsa65PublicKeyBytes>* public_key;
};

// Real ML-DSA-65 signer: the key is generated once through the pqcore C ABI.
class HostMlDsaSigner final : public pqfw::boot::ISignatureSigner {
 public:
  HostMlDsaSigner(const pqfw::abi::PqcoreEngineApi& api,
                  pqfw::abi::PqcoreModule module) noexcept
      : api_(api), module_(module), public_key_{}, secret_key_{} {}

  ~HostMlDsaSigner() {
    pqfw::secure_zeroize_array(secret_key_.data(), secret_key_.size());
  }

  [[nodiscard]] bool initialize() noexcept {
    if (api_.mldsa65_keygen == nullptr || api_.mldsa65_sign == nullptr) {
      return false;
    }
    pqfw::abi::PqcoreServiceOutput service{};
    const pqfw::abi::PqcoreError error = api_.mldsa65_keygen(
        module_,
        pqfw::abi::PqcoreBuffer{public_key_.data(),
                                static_cast<u32>(public_key_.size()), 0U},
        pqfw::abi::PqcoreBuffer{secret_key_.data(),
                                static_cast<u32>(secret_key_.size()), 0U},
        &service);
    return error.code == pqfw::abi::kPqcoreOk;
  }

  [[nodiscard]] pqfw::boot::SignatureAlgorithm algorithm() const noexcept override {
    return pqfw::boot::SignatureAlgorithm::kMlDsa65;
  }

  [[nodiscard]] pqfw::Result<u32> sign(ConstByteSpan message,
                                      ByteSpan signature_out) noexcept override {
    if (api_.mldsa65_sign == nullptr) {
      return pqfw::Error::kNotInitialized;
    }
    // The pqcore ABI requires the output descriptor to be exactly one
    // signature long.
    if (signature_out.size() < pqfw::abi::kPqcoreMldsa65SignatureBytes) {
      return pqfw::Error::kInvalidLength;
    }
    const u8 empty_context = 0U;
    pqfw::abi::PqcoreServiceOutput service{};
    const pqfw::abi::PqcoreError error = api_.mldsa65_sign(
        module_,
        pqfw::abi::PqcoreConstBuffer{secret_key_.data(),
                                     static_cast<u32>(secret_key_.size()), 0U},
        pqfw::abi::PqcoreConstBuffer{message.data(),
                                     static_cast<u32>(message.size()), 0U},
        pqfw::abi::PqcoreConstBuffer{&empty_context, 0U, 0U},
        pqfw::abi::PqcoreBuffer{
            signature_out.data(),
            static_cast<u32>(pqfw::abi::kPqcoreMldsa65SignatureBytes), 0U},
        &service);
    if (error.code != pqfw::abi::kPqcoreOk) {
      return pqfw::Error::kAuthenticationFailed;
    }
    return pqfw::abi::kPqcoreMldsa65SignatureBytes;
  }

  [[nodiscard]] std::array<u8, pqfw::abi::kPqcoreMldsa65PublicKeyBytes>&
  public_key() noexcept {
    return public_key_;
  }

 private:
  const pqfw::abi::PqcoreEngineApi& api_;
  pqfw::abi::PqcoreModule module_;
  std::array<u8, pqfw::abi::kPqcoreMldsa65PublicKeyBytes> public_key_;
  std::array<u8, pqfw::abi::kPqcoreMldsa65SecretKeyBytes> secret_key_;
};

pqfw::Result<void> ml_dsa_verify_quote(void* context, u32 algorithm,
                                       ConstByteSpan message,
                                       ConstByteSpan signature) noexcept {
  auto* verify_context = static_cast<MlDsaVerifyContext*>(context);
  if (algorithm !=
      static_cast<u32>(pqfw::boot::SignatureAlgorithm::kMlDsa65)) {
    return pqfw::Error::kUnsupported;
  }
  if (verify_context->api->mldsa65_verify == nullptr) {
    return pqfw::Error::kNotInitialized;
  }
  const u8 empty_context = 0U;
  pqfw::abi::PqcoreServiceOutput service{};
  const pqfw::abi::PqcoreError error = verify_context->api->mldsa65_verify(
      verify_context->module,
      pqfw::abi::PqcoreConstBuffer{verify_context->public_key->data(),
                                   static_cast<u32>(
                                       verify_context->public_key->size()),
                                   0U},
      pqfw::abi::PqcoreConstBuffer{message.data(),
                                   static_cast<u32>(message.size()), 0U},
      pqfw::abi::PqcoreConstBuffer{&empty_context, 0U, 0U},
      pqfw::abi::PqcoreConstBuffer{signature.data(),
                                   static_cast<u32>(signature.size()), 0U},
      &service);
  if (error.code != pqfw::abi::kPqcoreOk) {
    return pqfw::Error::kAuthenticationFailed;
  }
  return {};
}

}  // namespace

void test_attestation_real_mldsa() {
  PQFW_CHECK(pqfw::test::host_engine_init().is_ok());
  const pqfw::abi::PqcoreEngineApi* api = pqfw::test::host_engine_api();
  PQFW_CHECK(api != nullptr);
  if (api == nullptr) {
    return;
  }
  const pqfw::abi::PqcoreModule module = pqfw::test::host_engine_module();

  HostMlDsaSigner signer(*api, module);
  PQFW_CHECK(signer.initialize());

  // A real SHA3-256 hash provider drives the measurement log.
  pqfw::boot::PqcoreHashProvider hash(*api, module);
  pqfw::boot::MeasurementLog log;
  const std::array<u8, 5> stage_one{1U, 2U, 3U, 4U, 5U};
  PQFW_CHECK(log
                 .extend(1U, ConstByteSpan(stage_one.data(), stage_one.size()),
                         hash)
                 .is_ok());
  PQFW_CHECK(log.seal().is_ok());

  std::array<u8, pqfw::boot::kMaxQuoteBytes> quote{};
  const pqfw::Result<usize> signed_quote = pqfw::boot::sign_quote(
      log, ConstByteSpan(kNonce.data(), kNonce.size()), 9U, hash, signer,
      ByteSpan(quote.data(), quote.size()));
  PQFW_CHECK(signed_quote.is_ok());
  if (!signed_quote.is_ok()) {
    return;
  }
  PQFW_CHECK(signed_quote.value() ==
             pqfw::boot::kQuoteBodyBytes +
                 pqfw::abi::kPqcoreMldsa65SignatureBytes);

  MlDsaVerifyContext context{api, module, &signer.public_key()};
  const ConstByteSpan quote_span(quote.data(), signed_quote.value());
  PQFW_CHECK(pqfw::boot::verify_quote(
                 quote_span, 9U,
                 ConstByteSpan(kNonce.data(), kNonce.size()),
                 &ml_dsa_verify_quote, &context)
                 .is_ok());
  // Wrong nonce: replay.
  std::array<u8, pqfw::boot::kQuoteNonceBytes> stale_nonce = kNonce;
  stale_nonce[0] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_quote(
                 quote_span, 9U,
                 ConstByteSpan(stale_nonce.data(), stale_nonce.size()),
                 &ml_dsa_verify_quote, &context)
                 .error() == pqfw::Error::kReplay);
  // One flipped quote byte: real ML-DSA verify rejects it.
  std::array<u8, pqfw::boot::kMaxQuoteBytes> tampered = quote;
  tampered[pqfw::boot::kQuoteBodyBytes - 1U] ^= 0xFFU;
  PQFW_CHECK(pqfw::boot::verify_quote(
                 ConstByteSpan(tampered.data(), signed_quote.value()), 9U,
                 ConstByteSpan(kNonce.data(), kNonce.size()),
                 &ml_dsa_verify_quote, &context)
                 .error() == pqfw::Error::kAuthenticationFailed);
}
#else
void test_attestation_real_mldsa() {}
#endif  // PQFW_HAVE_PQCORE
