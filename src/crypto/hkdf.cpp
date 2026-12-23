#include "pqfw/crypto/hkdf.hpp"

#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace crypto {

namespace {

usize c_strlen(const char* text) noexcept {
  usize length = 0U;
  while (text[length] != '\0') {
    ++length;
  }
  return length;
}

bool c_streq(const char* left, const char* right) noexcept {
  usize index = 0U;
  while (left[index] != '\0' || right[index] != '\0') {
    if (left[index] != right[index]) {
      return false;
    }
    ++index;
  }
  return true;
}

}  // namespace

Result<void> hkdf_extract(IHmacSha256& hmac, ConstByteSpan salt,
                          ConstByteSpan ikm, ByteSpan prk_out) noexcept {
  if (prk_out.size() < kHmacSha256Bytes) {
    return Error::kInvalidLength;
  }
  return hmac.compute(salt, ikm, ByteSpan(prk_out.data(), kHmacSha256Bytes));
}

Result<void> hkdf_expand(IHmacSha256& hmac, ConstByteSpan prk,
                         ConstByteSpan info, ByteSpan okm_out) noexcept {
  if (prk.size() < kHmacSha256Bytes) {
    return Error::kInvalidLength;
  }
  if (okm_out.size() > 255U * kHmacSha256Bytes) {
    return Error::kOutOfRange;
  }
  std::array<u8, kHmacSha256Bytes + 1U + 512U> block{};
  if (info.size() > 512U) {
    return Error::kInvalidLength;
  }
  std::array<u8, kHmacSha256Bytes> previous{};
  usize written = 0U;
  u8 counter = 1U;
  while (written < okm_out.size()) {
    usize length = 0U;
    for (usize index = 0U; index < previous.size(); ++index) {
      block[length] = previous[index];
      ++length;
    }
    for (usize index = 0U; index < info.size(); ++index) {
      block[length] = info[index];
      ++length;
    }
    block[length] = counter;
    ++length;
    const Result<void> computed = hmac.compute(
        ConstByteSpan(prk.data(), kHmacSha256Bytes),
        ConstByteSpan(block.data(), length),
        ByteSpan(previous.data(), previous.size()));
    if (computed.is_err()) {
      return computed.error();
    }
    for (usize index = 0U; index < previous.size() && written < okm_out.size();
         ++index) {
      okm_out[written] = previous[index];
      ++written;
    }
    ++counter;
  }
  return {};
}

Result<void> hkdf_sha256(IHmacSha256& hmac, ConstByteSpan salt,
                         ConstByteSpan ikm, const char* label,
                         ByteSpan okm_out) noexcept {
  const ConstByteSpan info = hkdf_label(label);
  if (info.empty()) {
    return Error::kInvalidArgument;
  }
  std::array<u8, kHmacSha256Bytes> prk{};
  const Result<void> extracted = hkdf_extract(
      hmac, salt, ikm, ByteSpan(prk.data(), prk.size()));
  if (extracted.is_err()) {
    return extracted.error();
  }
  const Result<void> expanded = hkdf_expand(
      hmac, ConstByteSpan(prk.data(), prk.size()), info, okm_out);
  secure_zeroize_bytes(prk.data(), prk.size());
  return expanded;
}

ConstByteSpan hkdf_label(const char* name) noexcept {
  for (const HkdfLabel& entry : kHkdfLabels) {
    if (c_streq(entry.name, name)) {
      return ConstByteSpan(reinterpret_cast<const u8*>(entry.label),
                           c_strlen(entry.label));
    }
  }
  return ConstByteSpan();
}

}  // namespace crypto
}  // namespace pqfw
