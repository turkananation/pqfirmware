#include "pqfw/crypto/pqcore_key_service.hpp"

#include <array>

#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace crypto {

namespace {

constexpr u32 kHandleBytes = 4U;

u32 read_handle(const u8* data) noexcept { return read_le32(data); }

void write_handle(u8* data, u32 handle) noexcept {
  data[0] = static_cast<u8>(handle & 0xFFU);
  data[1] = static_cast<u8>((handle >> 8U) & 0xFFU);
  data[2] = static_cast<u8>((handle >> 16U) & 0xFFU);
  data[3] = static_cast<u8>((handle >> 24U) & 0xFFU);
}

}  // namespace

// --- KeyVault ---------------------------------------------------------------

KeyVault::KeyVault(KeySlotTable& table) noexcept
    : table_(table), secrets_{}, handles_{}, lengths_{}, kinds_{}, used_{} {}

Result<usize> KeyVault::slot_of(u32 handle) const noexcept {
  for (usize slot = 0U; slot < kSlots; ++slot) {
    if (used_[slot] && handles_[slot] == handle) {
      return slot;
    }
  }
  return Error::kNotFound;
}

Result<u32> KeyVault::store(KeyKind kind, ConstByteSpan secret) noexcept {
  if (secret.empty() || secret.size() > kMaxSecretBytes) {
    return Error::kInvalidLength;
  }
  usize slot = kSlots;
  for (usize index = 0U; index < kSlots; ++index) {
    if (!used_[index]) {
      slot = index;
      break;
    }
  }
  if (slot == kSlots) {
    return Error::kOutOfRange;
  }
  const Result<u32> handle = table_.allocate(static_cast<u32>(kind));
  if (handle.is_err()) {
    return handle.error();
  }
  for (usize index = 0U; index < secret.size(); ++index) {
    secrets_[slot][index] = secret[index];
  }
  handles_[slot] = handle.value();
  lengths_[slot] = static_cast<u32>(secret.size());
  kinds_[slot] = kind;
  used_[slot] = true;
  return handle.value();
}

Result<ConstByteSpan> KeyVault::secret(u32 handle) const noexcept {
  const Result<usize> slot = slot_of(handle);
  if (slot.is_err()) {
    return slot.error();
  }
  return ConstByteSpan(secrets_[slot.value()].data(), lengths_[slot.value()]);
}

Result<void> KeyVault::release(u32 handle) noexcept {
  const Result<usize> slot = slot_of(handle);
  if (slot.is_err()) {
    return slot.error();
  }
  secure_zeroize_bytes(secrets_[slot.value()].data(), lengths_[slot.value()]);
  lengths_[slot.value()] = 0U;
  used_[slot.value()] = false;
  const Result<void> retired = table_.retire(handle);
  const Result<void> released = table_.release(handle);
  handles_[slot.value()] = 0U;
  if (retired.is_err()) {
    return retired.error();
  }
  return released;
}

void KeyVault::zeroize_all() noexcept {
  for (usize slot = 0U; slot < kSlots; ++slot) {
    if (used_[slot]) {
      static_cast<void>(release(handles_[slot]));
    }
  }
}

usize KeyVault::live_slots() const noexcept {
  usize live = 0U;
  for (usize slot = 0U; slot < kSlots; ++slot) {
    if (used_[slot]) {
      ++live;
    }
  }
  return live;
}

// --- PqcoreKeyService ----------------------------------------------------

PqcoreKeyService::PqcoreKeyService(const abi::PqcoreEngineApi& api,
                                         abi::PqcoreModule module,
                                         KeyVault& vault) noexcept
    : api_(api), module_(module), vault_(vault), last_indicator_(0U),
      fault_latched_(false) {}

Result<void> PqcoreKeyService::execute(ServiceId id, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept {
  written = 0U;
  if (fault_latched_) {
    return Error::kFaultLatched;
  }
  switch (id) {
    case ServiceId::kMlDsa65Keygen:
      return mldsa65_keygen(out, written);
    case ServiceId::kMlDsa65Sign:
      return mldsa65_sign(in, out, written);
    case ServiceId::kMlDsa65Verify:
      return mldsa65_verify(in, out, written);
    case ServiceId::kSha256:
    case ServiceId::kRandomBytes:
    case ServiceId::kSha3_256:
    case ServiceId::kMlKem512Keygen:
    case ServiceId::kMlKem768Keygen:
    case ServiceId::kMlKem1024Keygen:
    case ServiceId::kMlDsa44Keygen:
    case ServiceId::kMlDsa87Keygen:
    case ServiceId::kLmsSign:
    case ServiceId::kSlhDsaSign:
    case ServiceId::kTestEcho:
      // ML-KEM-768 and ML-DSA-87 need a secret-use policy that does not exist
      // yet; they are refused, never approximated.
      return Error::kUnsupported;
  }
  return Error::kUnsupported;
}

Result<void> PqcoreKeyService::mldsa65_keygen(ByteSpan out,
                                                 u32& written) noexcept {
  if (api_.mldsa65_keygen == nullptr ||
      api_.module_declare_entropy_source == nullptr) {
    return Error::kNotInitialized;
  }
  if (out.size() < kHandleBytes + abi::kPqcoreMldsa65PublicKeyBytes) {
    return Error::kInvalidLength;
  }
  // Entropy is declared through the module boundary; a refusal latches.
  const abi::PqcoreError declared =
      api_.module_declare_entropy_source(module_, 0U, 256U);
  if (declared.code != abi::kPqcoreOk) {
    fault_latched_ = true;
    return Error::kEntropyFailure;
  }
  std::array<u8, abi::kPqcoreMldsa65SecretKeyBytes> secret{};
  abi::PqcoreBuffer public_key{out.data() + kHandleBytes,
                               abi::kPqcoreMldsa65PublicKeyBytes, 0U};
  abi::PqcoreBuffer secret_key{secret.data(),
                               abi::kPqcoreMldsa65SecretKeyBytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      api_.mldsa65_keygen(module_, public_key, secret_key, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(secret.data(), secret.size());
    return Error::kInternal;
  }
  const Result<u32> handle = vault_.store(
      KeyKind::kMlDsa65, ConstByteSpan(secret.data(), secret.size()));
  secure_zeroize_bytes(secret.data(), secret.size());
  if (handle.is_err()) {
    return handle.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + abi::kPqcoreMldsa65PublicKeyBytes;
  return {};
}

Result<void> PqcoreKeyService::mldsa65_sign(ConstByteSpan in,
                                               ByteSpan out,
                                               u32& written) noexcept {
  if (api_.mldsa65_sign == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < kHandleBytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < abi::kPqcoreMldsa65SignatureBytes) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const Result<ConstByteSpan> secret = vault_.secret(handle);
  if (secret.is_err()) {
    return secret.error();
  }
  abi::PqcoreConstBuffer secret_key{secret.value().data(),
                                    static_cast<u32>(secret.value().size()),
                                    0U};
  abi::PqcoreConstBuffer message{in.data() + kHandleBytes,
                                 static_cast<u32>(in.size() - kHandleBytes),
                                 0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreBuffer signature{out.data(),
                              abi::kPqcoreMldsa65SignatureBytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      api_.mldsa65_sign(module_, secret_key, message, context, signature,
                        &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return Error::kInternal;
  }
  written = abi::kPqcoreMldsa65SignatureBytes;
  return {};
}

Result<void> PqcoreKeyService::mldsa65_verify(ConstByteSpan in,
                                                 ByteSpan out,
                                                 u32& written) noexcept {
  if (api_.mldsa65_verify == nullptr) {
    return Error::kNotInitialized;
  }
  constexpr u32 kKey = abi::kPqcoreMldsa65PublicKeyBytes;
  constexpr u32 kSignature = abi::kPqcoreMldsa65SignatureBytes;
  if (in.size() < kKey + kSignature) {
    return Error::kInvalidLength;
  }
  if (out.size() < 1U) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer public_key{in.data(), kKey, 0U};
  abi::PqcoreConstBuffer signature{in.data() + kKey, kSignature, 0U};
  abi::PqcoreConstBuffer message{
      in.data() + kKey + kSignature,
      static_cast<u32>(in.size() - kKey - kSignature), 0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      api_.mldsa65_verify(module_, public_key, message, context, signature,
                          &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return Error::kAuthenticationFailed;
  }
  out[0] = 0U;
  written = 1U;
  return {};
}

}  // namespace crypto
}  // namespace pqfw
