#include "pqfw/crypto/pct_runner.hpp"

#include <array>

#include "pqfw/core/ct.hpp"
#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace crypto {

namespace {

constexpr usize kMldsa65PublicKey = static_cast<usize>(abi::kPqcoreMldsa65PublicKeyBytes);
constexpr usize kMldsa65SecretKey = static_cast<usize>(abi::kPqcoreMldsa65SecretKeyBytes);
constexpr usize kMldsa65Signature = static_cast<usize>(abi::kPqcoreMldsa65SignatureBytes);
constexpr usize kMldsa87PublicKey = static_cast<usize>(abi::kPqcoreMldsa87PublicKeyBytes);
constexpr usize kMldsa87SecretKey = static_cast<usize>(abi::kPqcoreMldsa87SecretKeyBytes);
constexpr usize kMldsa87Signature = static_cast<usize>(abi::kPqcoreMldsa87SignatureBytes);
constexpr usize kMlkem768EncapsulationKey =
    static_cast<usize>(abi::kPqcoreMlkem768EncapsulationKeyBytes);
constexpr usize kMlkem768DecapsulationKey =
    static_cast<usize>(abi::kPqcoreMlkem768DecapsulationKeyBytes);
constexpr usize kMlkem768Ciphertext =
    static_cast<usize>(abi::kPqcoreMlkem768CiphertextBytes);
constexpr usize kMlkemSharedSecret =
    static_cast<usize>(abi::kPqcoreMlkemSharedSecretBytes);
constexpr usize kPctMessageBytes = 32U;

constexpr abi::PqcoreBuffer output_buffer(u8* data, usize length) noexcept {
  return abi::PqcoreBuffer{data, static_cast<u32>(length), 0U};
}

constexpr abi::PqcoreConstBuffer input_buffer(const u8* data,
                                              usize length) noexcept {
  return abi::PqcoreConstBuffer{data, static_cast<u32>(length), 0U};
}

using MldsaKeygenFn = decltype(&abi::pqcore_mldsa65_keygen);
using MldsaSignFn = decltype(&abi::pqcore_mldsa65_sign);
using MldsaVerifyFn = decltype(&abi::pqcore_mldsa65_verify);

Result<void> pct_mldsa(MldsaKeygenFn keygen, MldsaSignFn sign,
                       MldsaVerifyFn verify, abi::PqcoreModule module,
                       u8* public_key, usize public_key_len, u8* secret_key,
                       usize secret_key_len, u8* signature, usize signature_len,
                       bool corrupt_public_key) noexcept {
  if ((keygen == nullptr) || (sign == nullptr) || (verify == nullptr)) {
    return Error::kNotInitialized;
  }
  std::array<u8, kPctMessageBytes> message{};
  for (usize index = 0U; index < message.size(); ++index) {
    message[index] = static_cast<u8>((index * 11U + 5U) & 0xFFU);
  }
  abi::PqcoreServiceOutput service{};

  abi::PqcoreError error =
      keygen(module, output_buffer(public_key, public_key_len),
             output_buffer(secret_key, secret_key_len), &service);
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_array(secret_key, secret_key_len);
    return Error::kSelfTestFailed;
  }
  error = sign(module, input_buffer(secret_key, secret_key_len),
               input_buffer(message.data(), message.size()),
               input_buffer(nullptr, 0U),
               output_buffer(signature, signature_len), &service);
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_array(secret_key, secret_key_len);
    secure_zeroize_array(signature, signature_len);
    return Error::kSelfTestFailed;
  }
#if defined(PQFW_FAULT_INJECTION)
  if (corrupt_public_key) {
    public_key[0] = static_cast<u8>(public_key[0] ^ 0xFFU);
  }
#else
  static_cast<void>(corrupt_public_key);
#endif
  error = verify(module, input_buffer(public_key, public_key_len),
                 input_buffer(message.data(), message.size()),
                 input_buffer(nullptr, 0U),
                 input_buffer(signature, signature_len), &service);

  secure_zeroize_array(secret_key, secret_key_len);
  secure_zeroize_array(signature, signature_len);
  return (error.code == abi::kPqcoreOk) ? Result<void>{}
                                        : Result<void>{Error::kSelfTestFailed};
}

Result<void> pct_mlkem768(const abi::PqcoreEngineApi& api,
                          abi::PqcoreModule module,
                          bool corrupt_ciphertext) noexcept {
  if ((api.mlkem768_keygen == nullptr) || (api.mlkem768_encaps == nullptr) ||
      (api.mlkem768_decaps == nullptr)) {
    return Error::kNotInitialized;
  }
  std::array<u8, kMlkem768EncapsulationKey> encapsulation_key{};
  std::array<u8, kMlkem768DecapsulationKey> decapsulation_key{};
  std::array<u8, kMlkem768Ciphertext> ciphertext{};
  std::array<u8, kMlkemSharedSecret> shared_one{};
  std::array<u8, kMlkemSharedSecret> shared_two{};
  abi::PqcoreServiceOutput service{};

  abi::PqcoreError error = api.mlkem768_keygen(
      module, output_buffer(encapsulation_key.data(), encapsulation_key.size()),
      output_buffer(decapsulation_key.data(), decapsulation_key.size()), &service);
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_array(decapsulation_key.data(), decapsulation_key.size());
    return Error::kSelfTestFailed;
  }
  error = api.mlkem768_encaps(
      module, input_buffer(encapsulation_key.data(), encapsulation_key.size()),
      output_buffer(ciphertext.data(), ciphertext.size()),
      output_buffer(shared_one.data(), shared_one.size()), &service);
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_array(decapsulation_key.data(), decapsulation_key.size());
    return Error::kSelfTestFailed;
  }

#if defined(PQFW_FAULT_INJECTION)
  if (corrupt_ciphertext) {
    ciphertext[0] = static_cast<u8>(ciphertext[0] ^ 0xFFU);
  }
#else
  static_cast<void>(corrupt_ciphertext);
#endif

  error = api.mlkem768_decaps(
      module, input_buffer(decapsulation_key.data(), decapsulation_key.size()),
      input_buffer(ciphertext.data(), ciphertext.size()),
      output_buffer(shared_two.data(), shared_two.size()), &service);

  const bool match = ct_equal_bytes(shared_one.data(), shared_two.data(),
                                    shared_one.size());
  secure_zeroize_array(decapsulation_key.data(), decapsulation_key.size());
  secure_zeroize_array(shared_one.data(), shared_one.size());
  secure_zeroize_array(shared_two.data(), shared_two.size());
  if ((error.code != abi::kPqcoreOk) || !match) {
    return Error::kSelfTestFailed;
  }
  return {};
}

}  // namespace

Result<void> PctRunner::run(ServiceId id, ConstByteSpan input,
                            ByteSpan scratch) noexcept {
  passed_ = false;
  if (!is_deterministic(id)) {
    return Error::kUnsupported;
  }
  if (scratch.size() < 32U) {
    return Error::kInvalidLength;
  }
  std::array<u8, 32> first{};
  std::array<u8, 32> second{};
  const Result<CryptoOutcome> one =
      service_.execute(id, input, ByteSpan(first.data(), first.size()));
  if (one.is_err()) {
    return one.error();
  }
  const Result<CryptoOutcome> two =
      service_.execute(id, input, ByteSpan(second.data(), second.size()));
  if (two.is_err()) {
    return two.error();
  }
  ++runs_;
  if (one.value().written != two.value().written) {
    return Error::kSelfTestFailed;
  }
  if (!ct_equal_bytes(first.data(), second.data(),
                      static_cast<usize>(one.value().written))) {
    return Error::kSelfTestFailed;
  }
  passed_ = true;
  return {};
}

Result<void> PctRunner::run_engine(const abi::PqcoreEngineApi& api,
                                   abi::PqcoreModule module,
                                   PctAlgorithm algorithm,
                                   bool corrupt_public_key_for_test) noexcept {
#if !defined(PQFW_FAULT_INJECTION)
  if (corrupt_public_key_for_test) {
    return Error::kUnsupported;
  }
#endif
  switch (algorithm) {
    case PctAlgorithm::kMlDsa65: {
      std::array<u8, kMldsa65PublicKey> public_key{};
      std::array<u8, kMldsa65SecretKey> secret_key{};
      std::array<u8, kMldsa65Signature> signature{};
      return pct_mldsa(api.mldsa65_keygen, api.mldsa65_sign, api.mldsa65_verify,
                       module, public_key.data(), public_key.size(),
                       secret_key.data(), secret_key.size(),
                       signature.data(), signature.size(),
                       corrupt_public_key_for_test);
    }
    case PctAlgorithm::kMlDsa87: {
      std::array<u8, kMldsa87PublicKey> public_key{};
      std::array<u8, kMldsa87SecretKey> secret_key{};
      std::array<u8, kMldsa87Signature> signature{};
      return pct_mldsa(api.mldsa87_keygen, api.mldsa87_sign, api.mldsa87_verify,
                       module, public_key.data(), public_key.size(),
                       secret_key.data(), secret_key.size(),
                       signature.data(), signature.size(),
                       corrupt_public_key_for_test);
    }
    case PctAlgorithm::kMlKem768:
      return pct_mlkem768(api, module, corrupt_public_key_for_test);
    default:
      return Error::kUnsupported;
  }
}

}  // namespace crypto
}  // namespace pqfw
