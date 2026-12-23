#include "pqfw/boot/attestation.hpp"

#include "pqfw/core/ct.hpp"

namespace pqfw {
namespace boot {

namespace {

constexpr usize kVersionOffset = 0U;
constexpr usize kSvnOffset = 4U;
constexpr usize kStageCountOffset = 8U;
constexpr usize kAlgorithmOffset = 12U;
constexpr usize kNonceOffset = 16U;
constexpr usize kMeasurementOffset = kNonceOffset + kQuoteNonceBytes;

Result<void> copy_into(ByteSpan out, usize offset, ConstByteSpan source) noexcept {
  const Result<ByteSpan> target = out.subspan(offset, source.size());
  if (target.is_err()) {
    return target.error();
  }
  for (usize index = 0U; index < source.size(); ++index) {
    target.value()[index] = source[index];
  }
  return {};
}

}  // namespace

Result<void> encode_quote_body(const QuoteBody& body, ByteSpan out) noexcept {
  if (out.size() < kQuoteBodyBytes) {
    return Error::kInvalidLength;
  }
  Result<void> written = write_be32(out, kVersionOffset, body.version);
  if (written.is_err()) {
    return written;
  }
  written = write_be32(out, kSvnOffset, body.svn);
  if (written.is_err()) {
    return written;
  }
  written = write_be32(out, kStageCountOffset, body.stage_count);
  if (written.is_err()) {
    return written;
  }
  written = write_be32(out, kAlgorithmOffset, body.algorithm);
  if (written.is_err()) {
    return written;
  }
  written = copy_into(out, kNonceOffset,
                      ConstByteSpan(body.nonce.data(), body.nonce.size()));
  if (written.is_err()) {
    return written;
  }
  return copy_into(
      out, kMeasurementOffset,
      ConstByteSpan(body.measurement.data(), body.measurement.size()));
}

Result<QuoteBody> decode_quote_body(ConstByteSpan in) noexcept {
  if (in.size() != kQuoteBodyBytes) {
    return Error::kInvalidLength;
  }
  const Result<u32> version = read_be32(in, kVersionOffset);
  const Result<u32> svn = read_be32(in, kSvnOffset);
  const Result<u32> stages = read_be32(in, kStageCountOffset);
  const Result<u32> algorithm = read_be32(in, kAlgorithmOffset);
  if (version.is_err() || svn.is_err() || stages.is_err() ||
      algorithm.is_err()) {
    return Error::kInvalidLength;
  }
  if (version.value() != kQuoteVersion) {
    return Error::kUnsupported;
  }
  QuoteBody body{};
  body.version = version.value();
  body.svn = svn.value();
  body.stage_count = stages.value();
  body.algorithm = algorithm.value();
  for (usize index = 0U; index < kQuoteNonceBytes; ++index) {
    body.nonce[index] = in[kNonceOffset + index];
  }
  for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
    body.measurement[index] = in[kMeasurementOffset + index];
  }
  return body;
}

Result<QuoteBody> build_quote_body(const MeasurementLog& log,
                                   ConstByteSpan nonce, u32 svn,
                                   SignatureAlgorithm algorithm,
                                   IHashProvider& hash) noexcept {
  if (!log.sealed() || log.count() == 0U) {
    return Error::kInvalidState;
  }
  if (nonce.size() != kQuoteNonceBytes) {
    return Error::kInvalidLength;
  }
  QuoteBody body{};
  body.version = kQuoteVersion;
  body.svn = svn;
  body.stage_count = static_cast<u32>(log.count());
  body.algorithm = static_cast<u32>(algorithm);
  for (usize index = 0U; index < kQuoteNonceBytes; ++index) {
    body.nonce[index] = nonce[index];
  }
  const Result<void> digest = log.final_digest(
      hash, ByteSpan(body.measurement.data(), body.measurement.size()));
  if (digest.is_err()) {
    return digest.error();
  }
  return body;
}

Result<usize> sign_quote(const MeasurementLog& log, ConstByteSpan nonce,
                         u32 svn, IHashProvider& hash,
                         ISignatureSigner& signer, ByteSpan out) noexcept {
  if (out.size() < kQuoteBodyBytes) {
    return Error::kInvalidLength;
  }
  const Result<QuoteBody> built =
      build_quote_body(log, nonce, svn, signer.algorithm(), hash);
  if (built.is_err()) {
    return built.error();
  }
  const QuoteBody& body = built.value();
  const Result<void> encoded =
      encode_quote_body(body, out.first(kQuoteBodyBytes).value());
  if (encoded.is_err()) {
    return encoded.error();
  }

  const Result<ByteSpan> signature_area =
      out.subspan(kQuoteBodyBytes, out.size() - kQuoteBodyBytes);
  if (signature_area.is_err()) {
    return signature_area.error();
  }
  const Result<u32> signature_length = signer.sign(
      ConstByteSpan(out.data(), kQuoteBodyBytes), signature_area.value());
  if (signature_length.is_err()) {
    return signature_length.error();
  }
  if (signature_length.value() > signature_area.value().size()) {
    return Error::kInternal;
  }
  return kQuoteBodyBytes + static_cast<usize>(signature_length.value());
}

Result<void> verify_quote(ConstByteSpan quote, u32 expected_svn,
                          ConstByteSpan expected_nonce, QuoteVerifyFn verify,
                          void* context) noexcept {
  if (verify == nullptr) {
    return Error::kNotInitialized;
  }
  if (quote.size() <= kQuoteBodyBytes) {
    return Error::kInvalidLength;
  }
  const Result<QuoteBody> decoded = decode_quote_body(quote.first(kQuoteBodyBytes).value());
  if (decoded.is_err()) {
    return decoded.error();
  }
  const QuoteBody& body = decoded.value();
  if (body.svn != expected_svn) {
    return Error::kRollback;
  }
  if (body.stage_count == 0U) {
    return Error::kInvalidState;
  }
  if (expected_nonce.size() != kQuoteNonceBytes) {
    return Error::kInvalidLength;
  }
  if (!ct_equal_bytes(body.nonce.data(), expected_nonce.data(),
                      kQuoteNonceBytes)) {
    return Error::kReplay;
  }
  const Result<ConstByteSpan> signature =
      quote.subspan(kQuoteBodyBytes, quote.size() - kQuoteBodyBytes);
  if (signature.is_err()) {
    return signature.error();
  }
  return verify(context, body.algorithm,
                ConstByteSpan(quote.data(), kQuoteBodyBytes), signature.value());
}

}  // namespace boot
}  // namespace pqfw
