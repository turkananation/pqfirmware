#include "pqfw/crypto/pqcore_key_service.hpp"

#include <array>

#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace crypto {

namespace {

constexpr u32 kHandleBytes = 4U;
constexpr u32 kStatusBytes = 1U;

u32 read_handle(const u8* data) noexcept { return read_le32(data); }

void write_handle(u8* data, u32 handle) noexcept {
  data[0] = static_cast<u8>(handle & 0xFFU);
  data[1] = static_cast<u8>((handle >> 8U) & 0xFFU);
  data[2] = static_cast<u8>((handle >> 16U) & 0xFFU);
  data[3] = static_cast<u8>((handle >> 24U) & 0xFFU);
}

// Maps the pqcore status vocabulary onto the firmware's internal errors. The
// numeric values are different ABIs and are never interchanged.
Error map_pqcore_error(i32 code) noexcept {
  switch (code) {
    case abi::kPqcoreOk:
      return Error::kNone;
    case abi::kPqcoreInvalidArgument:
      return Error::kInvalidArgument;
    case abi::kPqcoreInvalidLength:
      return Error::kInvalidLength;
    case abi::kPqcoreOutOfRange:
      return Error::kOutOfRange;
    case abi::kPqcoreOverflow:
      return Error::kOverflow;
    case abi::kPqcoreUnsupported:
      return Error::kUnsupported;
    case abi::kPqcoreNotInitialized:
      return Error::kNotInitialized;
    case abi::kPqcoreInvalidState:
      return Error::kInvalidState;
    case abi::kPqcoreSelfTestFailed:
      return Error::kSelfTestFailed;
    case abi::kPqcoreIntegrityFailed:
      return Error::kIntegrityFailed;
    case abi::kPqcoreEntropyFailure:
      return Error::kEntropyFailure;
    case abi::kPqcoreAuthenticationFailed:
      return Error::kAuthenticationFailed;
    case abi::kPqcoreInternal:
      return Error::kInternal;
  }
  return Error::kInternal;
}

}  // namespace

// --- KeyVault ---------------------------------------------------------------

Result<usize> KeyVault::slot_of(u32 handle) const noexcept {
  if (handle == 0U) {
    return Error::kInvalidArgument;
  }
  for (usize slot = 0U; slot < kSlots; ++slot) {
    if (used_[slot] && handles_[slot] == handle) {
      return slot;
    }
  }
  return Error::kNotFound;
}

ByteSpan KeyVault::slot_bytes(usize slot) noexcept {
  const usize offset = slot * kMaxSecretBytes;
  if (offset >= storage_.size()) {
    return ByteSpan();
  }
  const usize available = storage_.size() - offset;
  return ByteSpan(storage_.data() + offset,
                  min_value(available, kMaxSecretBytes));
}

Result<u32> KeyVault::store(KeyKind kind, ConstByteSpan secret) noexcept {
  if (secret.empty() || secret.size() > kMaxSecretBytes) {
    return Error::kInvalidLength;
  }
  if (!storage_bound()) {
    return Error::kOutOfRange;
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
  const ByteSpan destination = slot_bytes(slot);
  for (usize index = 0U; index < secret.size(); ++index) {
    destination[index] = secret[index];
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
  const usize offset = slot.value() * kMaxSecretBytes;
  if (offset >= storage_.size()) {
    return Error::kOutOfRange;
  }
  return ConstByteSpan(storage_.data() + offset, lengths_[slot.value()]);
}

Result<KeyKind> KeyVault::kind(u32 handle) const noexcept {
  const Result<usize> slot = slot_of(handle);
  if (slot.is_err()) {
    return slot.error();
  }
  return kinds_[slot.value()];
}

Result<void> KeyVault::release(u32 handle) noexcept {
  const Result<usize> slot = slot_of(handle);
  if (slot.is_err()) {
    return slot.error();
  }
  const usize index = slot.value();
  const usize offset = index * kMaxSecretBytes;
  secure_zeroize_bytes(storage_.data() + offset, lengths_[index]);
  lengths_[index] = 0U;
  used_[index] = false;
  handles_[index] = 0U;
  kinds_[index] = KeyKind::kMlDsa65;
  const Result<void> retired = table_.retire(handle);
  const Result<void> released = table_.release(handle);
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

void KeyVault::scrub() noexcept {
  zeroize_all();
  secure_zeroize_bytes(storage_.data(), min_value(storage_.size(), kStorageBytes));
  handles_.fill(0U);
  lengths_.fill(0U);
  kinds_.fill(KeyKind::kMlDsa65);
  used_.fill(false);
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

// --- PqcoreKeyService -------------------------------------------------------

Result<void> PqcoreKeyService::bind(const abi::PqcoreEngineApi& api,
                                    abi::PqcoreModule module, KeyVault& vault,
                                    u8 entropy_class,
                                    u16 entropy_bits) noexcept {
  if (!vault.storage_bound()) {
    return Error::kInvalidArgument;
  }
  api_ = &api;
  module_ = module;
  vault_ = &vault;
  entropy_class_ = entropy_class;
  entropy_bits_ = entropy_bits;
  fault_latched_ = false;
  return {};
}

void PqcoreKeyService::zeroize_all() noexcept {
  if (vault_ != nullptr) {
    vault_->zeroize_all();
  }
  for (usize slot = 0U; slot < public_handles_.size(); ++slot) {
    secure_zeroize_bytes(public_keys_[slot].data(), public_keys_[slot].size());
    public_lengths_[slot] = 0U;
    public_handles_[slot] = 0U;
  }
}

Result<void> PqcoreKeyService::declare_entropy() noexcept {
  if (api_ == nullptr || api_->module_declare_entropy_source == nullptr) {
    return Error::kNotInitialized;
  }
  const abi::PqcoreError declared = api_->module_declare_entropy_source(
      module_, entropy_class_, entropy_bits_);
  if (declared.code != abi::kPqcoreOk) {
    fault_latched_ = true;
    zeroize_all();
    return Error::kEntropyFailure;
  }
  return {};
}

Error PqcoreKeyService::record_error(Error error) noexcept {
  if (error == Error::kEntropyFailure) {
    fault_latched_ = true;
    zeroize_all();
  }
  return error;
}

PqcoreKeyService::MldsaParams PqcoreKeyService::mldsa_params(
    KeyKind kind) const noexcept {
  MldsaParams params{};
  params.kind = kind;
  switch (kind) {
    case KeyKind::kMlDsa44:
      params.public_key_bytes = abi::kPqcoreMldsa44PublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreMldsa44SecretKeyBytes;
      params.signature_bytes = abi::kPqcoreMldsa44SignatureBytes;
      params.keygen = api_->mldsa44_keygen;
      params.sign = api_->mldsa44_sign;
      params.verify = api_->mldsa44_verify;
      break;
    case KeyKind::kMlDsa65:
      params.public_key_bytes = abi::kPqcoreMldsa65PublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreMldsa65SecretKeyBytes;
      params.signature_bytes = abi::kPqcoreMldsa65SignatureBytes;
      params.keygen = api_->mldsa65_keygen;
      params.sign = api_->mldsa65_sign;
      params.verify = api_->mldsa65_verify;
      break;
    case KeyKind::kMlDsa87:
      params.public_key_bytes = abi::kPqcoreMldsa87PublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreMldsa87SecretKeyBytes;
      params.signature_bytes = abi::kPqcoreMldsa87SignatureBytes;
      params.keygen = api_->mldsa87_keygen;
      params.sign = api_->mldsa87_sign;
      params.verify = api_->mldsa87_verify;
      break;
    case KeyKind::kMlKem768:
    case KeyKind::kSharedSecret:
    case KeyKind::kMlKem512:
    case KeyKind::kMlKem1024:
    case KeyKind::kSlhDsa128f:
    case KeyKind::kSlhDsa128s:
    case KeyKind::kSlhDsa192s:
    case KeyKind::kSlhDsa192f:
    case KeyKind::kSlhDsa256s:
    case KeyKind::kSlhDsa256f:
    case KeyKind::kSlhDsaShake128s:
    case KeyKind::kSlhDsaShake128f:
    case KeyKind::kSlhDsaShake192s:
    case KeyKind::kSlhDsaShake192f:
    case KeyKind::kSlhDsaShake256s:
    case KeyKind::kSlhDsaShake256f:
    case KeyKind::kFnDsa512:
    case KeyKind::kFnDsa1024:
    case KeyKind::kHqc128:
    case KeyKind::kHqc192:
    case KeyKind::kHqc256:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
    default:
      break;
  }
  return params;
}

PqcoreKeyService::MlkemParams PqcoreKeyService::mlkem_params(
    KeyKind kind) const noexcept {
  MlkemParams params{};
  params.kind = kind;
  switch (kind) {
    case KeyKind::kMlKem512:
      params.encapsulation_key_bytes = abi::kPqcoreMlkem512EncapsulationKeyBytes;
      params.decapsulation_key_bytes =
          abi::kPqcoreMlkem512DecapsulationKeyBytes;
      params.ciphertext_bytes = abi::kPqcoreMlkem512CiphertextBytes;
      params.keygen = api_->mlkem512_keygen;
      params.encaps = api_->mlkem512_encaps;
      params.decaps = api_->mlkem512_decaps;
      break;
    case KeyKind::kMlKem768:
      params.encapsulation_key_bytes = abi::kPqcoreMlkem768EncapsulationKeyBytes;
      params.decapsulation_key_bytes =
          abi::kPqcoreMlkem768DecapsulationKeyBytes;
      params.ciphertext_bytes = abi::kPqcoreMlkem768CiphertextBytes;
      params.keygen = api_->mlkem768_keygen;
      params.encaps = api_->mlkem768_encaps;
      params.decaps = api_->mlkem768_decaps;
      break;
    case KeyKind::kMlKem1024:
      params.encapsulation_key_bytes = abi::kPqcoreMlkem1024EncapsulationKeyBytes;
      params.decapsulation_key_bytes =
          abi::kPqcoreMlkem1024DecapsulationKeyBytes;
      params.ciphertext_bytes = abi::kPqcoreMlkem1024CiphertextBytes;
      params.keygen = api_->mlkem1024_keygen;
      params.encaps = api_->mlkem1024_encaps;
      params.decaps = api_->mlkem1024_decaps;
      break;
    case KeyKind::kMlDsa65:
    case KeyKind::kMlDsa87:
    case KeyKind::kSharedSecret:
    case KeyKind::kMlDsa44:
    case KeyKind::kSlhDsa128f:
    case KeyKind::kSlhDsa128s:
    case KeyKind::kSlhDsa192s:
    case KeyKind::kSlhDsa192f:
    case KeyKind::kSlhDsa256s:
    case KeyKind::kSlhDsa256f:
    case KeyKind::kSlhDsaShake128s:
    case KeyKind::kSlhDsaShake128f:
    case KeyKind::kSlhDsaShake192s:
    case KeyKind::kSlhDsaShake192f:
    case KeyKind::kSlhDsaShake256s:
    case KeyKind::kSlhDsaShake256f:
    case KeyKind::kFnDsa512:
    case KeyKind::kFnDsa1024:
    case KeyKind::kHqc128:
    case KeyKind::kHqc192:
    case KeyKind::kHqc256:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
    default:
      break;
  }
  return params;
}

PqcoreKeyService::SlhdsaParams PqcoreKeyService::slhdsa_params(
    KeyKind kind) const noexcept {
  SlhdsaParams params{};
  params.kind = kind;
  if (api_ == nullptr) {
    return params;
  }
  switch (kind) {
    case KeyKind::kSlhDsa128s:
      params.public_key_bytes = abi::kPqcoreSlhdsa128sPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa128sSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa128sSignatureBytes;
      params.keygen = api_->slhdsa128s_keygen;
      params.sign = api_->slhdsa128s_sign;
      params.verify = api_->slhdsa128s_verify;
      break;
    case KeyKind::kSlhDsa128f:
      params.public_key_bytes = abi::kPqcoreSlhdsa128fPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa128fSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa128fSignatureBytes;
      params.keygen = api_->slhdsa128f_keygen;
      params.sign = api_->slhdsa128f_sign;
      params.verify = api_->slhdsa128f_verify;
      break;
    case KeyKind::kSlhDsa192s:
      params.public_key_bytes = abi::kPqcoreSlhdsa192sPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa192sSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa192sSignatureBytes;
      params.keygen = api_->slhdsa192s_keygen;
      params.sign = api_->slhdsa192s_sign;
      params.verify = api_->slhdsa192s_verify;
      break;
    case KeyKind::kSlhDsa192f:
      params.public_key_bytes = abi::kPqcoreSlhdsa192fPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa192fSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa192fSignatureBytes;
      params.keygen = api_->slhdsa192f_keygen;
      params.sign = api_->slhdsa192f_sign;
      params.verify = api_->slhdsa192f_verify;
      break;
    case KeyKind::kSlhDsa256s:
      params.public_key_bytes = abi::kPqcoreSlhdsa256sPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa256sSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa256sSignatureBytes;
      params.keygen = api_->slhdsa256s_keygen;
      params.sign = api_->slhdsa256s_sign;
      params.verify = api_->slhdsa256s_verify;
      break;
    case KeyKind::kSlhDsa256f:
      params.public_key_bytes = abi::kPqcoreSlhdsa256fPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa256fSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa256fSignatureBytes;
      params.keygen = api_->slhdsa256f_keygen;
      params.sign = api_->slhdsa256f_sign;
      params.verify = api_->slhdsa256f_verify;
      break;
    case KeyKind::kSlhDsaShake128s:
      params.public_key_bytes = abi::kPqcoreSlhdsa128sPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa128sSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa128sSignatureBytes;
      params.keygen = api_->slhdsa_shake128s_keygen;
      params.sign = api_->slhdsa_shake128s_sign;
      params.verify = api_->slhdsa_shake128s_verify;
      break;
    case KeyKind::kSlhDsaShake128f:
      params.public_key_bytes = abi::kPqcoreSlhdsa128fPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa128fSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa128fSignatureBytes;
      params.keygen = api_->slhdsa_shake128f_keygen;
      params.sign = api_->slhdsa_shake128f_sign;
      params.verify = api_->slhdsa_shake128f_verify;
      break;
    case KeyKind::kSlhDsaShake192s:
      params.public_key_bytes = abi::kPqcoreSlhdsa192sPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa192sSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa192sSignatureBytes;
      params.keygen = api_->slhdsa_shake192s_keygen;
      params.sign = api_->slhdsa_shake192s_sign;
      params.verify = api_->slhdsa_shake192s_verify;
      break;
    case KeyKind::kSlhDsaShake192f:
      params.public_key_bytes = abi::kPqcoreSlhdsa192fPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa192fSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa192fSignatureBytes;
      params.keygen = api_->slhdsa_shake192f_keygen;
      params.sign = api_->slhdsa_shake192f_sign;
      params.verify = api_->slhdsa_shake192f_verify;
      break;
    case KeyKind::kSlhDsaShake256s:
      params.public_key_bytes = abi::kPqcoreSlhdsa256sPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa256sSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa256sSignatureBytes;
      params.keygen = api_->slhdsa_shake256s_keygen;
      params.sign = api_->slhdsa_shake256s_sign;
      params.verify = api_->slhdsa_shake256s_verify;
      break;
    case KeyKind::kSlhDsaShake256f:
      params.public_key_bytes = abi::kPqcoreSlhdsa256fPublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreSlhdsa256fSecretKeyBytes;
      params.signature_bytes = abi::kPqcoreSlhdsa256fSignatureBytes;
      params.keygen = api_->slhdsa_shake256f_keygen;
      params.sign = api_->slhdsa_shake256f_sign;
      params.verify = api_->slhdsa_shake256f_verify;
      break;
    case KeyKind::kMlDsa65:
    case KeyKind::kMlDsa87:
    case KeyKind::kMlKem768:
    case KeyKind::kSharedSecret:
    case KeyKind::kMlDsa44:
    case KeyKind::kMlKem512:
    case KeyKind::kMlKem1024:
    case KeyKind::kFnDsa512:
    case KeyKind::kFnDsa1024:
    case KeyKind::kHqc128:
    case KeyKind::kHqc192:
    case KeyKind::kHqc256:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      break;
  }
  return params;
}

PqcoreKeyService::FndsaParams PqcoreKeyService::fndsa_params(
    KeyKind kind) const noexcept {
  FndsaParams params{};
  params.kind = kind;
  if (api_ == nullptr) {
    return params;
  }
  switch (kind) {
    case KeyKind::kFnDsa512:
      params.public_key_bytes = abi::kPqcoreFndsa512PublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreFndsa512SecretKeyBytes;
      params.signature_bytes = abi::kPqcoreFndsa512SignatureBytes;
      params.keygen = api_->fndsa512_keygen;
      params.sign = api_->fndsa512_sign;
      params.verify = api_->fndsa512_verify;
      break;
    case KeyKind::kFnDsa1024:
      params.public_key_bytes = abi::kPqcoreFndsa1024PublicKeyBytes;
      params.secret_key_bytes = abi::kPqcoreFndsa1024SecretKeyBytes;
      params.signature_bytes = abi::kPqcoreFndsa1024SignatureBytes;
      params.keygen = api_->fndsa1024_keygen;
      params.sign = api_->fndsa1024_sign;
      params.verify = api_->fndsa1024_verify;
      break;
    case KeyKind::kMlDsa65:
    case KeyKind::kMlDsa87:
    case KeyKind::kMlKem768:
    case KeyKind::kSharedSecret:
    case KeyKind::kMlDsa44:
    case KeyKind::kMlKem512:
    case KeyKind::kMlKem1024:
    case KeyKind::kSlhDsa128f:
    case KeyKind::kSlhDsa128s:
    case KeyKind::kSlhDsa192s:
    case KeyKind::kSlhDsa192f:
    case KeyKind::kSlhDsa256s:
    case KeyKind::kSlhDsa256f:
    case KeyKind::kSlhDsaShake128s:
    case KeyKind::kSlhDsaShake128f:
    case KeyKind::kSlhDsaShake192s:
    case KeyKind::kSlhDsaShake192f:
    case KeyKind::kSlhDsaShake256s:
    case KeyKind::kSlhDsaShake256f:
    case KeyKind::kHqc128:
    case KeyKind::kHqc192:
    case KeyKind::kHqc256:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      break;
  }
  return params;
}

PqcoreKeyService::HqcParams PqcoreKeyService::hqc_params(
    KeyKind kind) const noexcept {
  HqcParams params{};
  params.kind = kind;
  if (api_ == nullptr) {
    return params;
  }
  switch (kind) {
    case KeyKind::kHqc128:
      params.encapsulation_key_bytes = abi::kPqcoreHqc128EncapsulationKeyBytes;
      params.decapsulation_key_bytes = abi::kPqcoreHqc128DecapsulationKeyBytes;
      params.ciphertext_bytes = abi::kPqcoreHqc128CiphertextBytes;
      params.keygen = api_->hqc128_keygen;
      params.encaps = api_->hqc128_encaps;
      params.decaps = api_->hqc128_decaps;
      break;
    case KeyKind::kHqc192:
      params.encapsulation_key_bytes = abi::kPqcoreHqc192EncapsulationKeyBytes;
      params.decapsulation_key_bytes = abi::kPqcoreHqc192DecapsulationKeyBytes;
      params.ciphertext_bytes = abi::kPqcoreHqc192CiphertextBytes;
      params.keygen = api_->hqc192_keygen;
      params.encaps = api_->hqc192_encaps;
      params.decaps = api_->hqc192_decaps;
      break;
    case KeyKind::kHqc256:
      params.encapsulation_key_bytes = abi::kPqcoreHqc256EncapsulationKeyBytes;
      params.decapsulation_key_bytes = abi::kPqcoreHqc256DecapsulationKeyBytes;
      params.ciphertext_bytes = abi::kPqcoreHqc256CiphertextBytes;
      params.keygen = api_->hqc256_keygen;
      params.encaps = api_->hqc256_encaps;
      params.decaps = api_->hqc256_decaps;
      break;
    case KeyKind::kMlDsa65:
    case KeyKind::kMlDsa87:
    case KeyKind::kMlKem768:
    case KeyKind::kSharedSecret:
    case KeyKind::kMlDsa44:
    case KeyKind::kMlKem512:
    case KeyKind::kMlKem1024:
    case KeyKind::kSlhDsa128f:
    case KeyKind::kSlhDsa128s:
    case KeyKind::kSlhDsa192s:
    case KeyKind::kSlhDsa192f:
    case KeyKind::kSlhDsa256s:
    case KeyKind::kSlhDsa256f:
    case KeyKind::kSlhDsaShake128s:
    case KeyKind::kSlhDsaShake128f:
    case KeyKind::kSlhDsaShake192s:
    case KeyKind::kSlhDsaShake192f:
    case KeyKind::kSlhDsaShake256s:
    case KeyKind::kSlhDsaShake256f:
    case KeyKind::kFnDsa512:
    case KeyKind::kFnDsa1024:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      break;
  }
  return params;
}

Result<void> PqcoreKeyService::execute(ServiceId id, ConstByteSpan in,
                                       ByteSpan out, u32& written) noexcept {
  written = 0U;
  if (fault_latched_) {
    return Error::kFaultLatched;
  }
  if (api_ == nullptr || vault_ == nullptr) {
    return Error::kNotInitialized;
  }
  switch (id) {
    case ServiceId::kSha256:
    case ServiceId::kSha3_256:
    case ServiceId::kShake128:
    case ServiceId::kShake256:
      return hash_digest(id, in, out, written);
    case ServiceId::kRandomBytes:
      return random_bytes(in, out, written);

    case ServiceId::kMlDsa44Keygen:
      return mldsa_keygen(KeyKind::kMlDsa44, out, written);
    case ServiceId::kMlDsa65Keygen:
      return mldsa_keygen(KeyKind::kMlDsa65, out, written);
    case ServiceId::kMlDsa87Keygen:
      return mldsa_keygen(KeyKind::kMlDsa87, out, written);
    case ServiceId::kMlDsa44Sign:
      return mldsa_sign(KeyKind::kMlDsa44, in, out, written);
    case ServiceId::kMlDsa65Sign:
      return mldsa_sign(KeyKind::kMlDsa65, in, out, written);
    case ServiceId::kMlDsa87Sign:
      return mldsa_sign(KeyKind::kMlDsa87, in, out, written);
    case ServiceId::kMlDsa44Verify:
      return mldsa_verify(KeyKind::kMlDsa44, in, out, written);
    case ServiceId::kMlDsa65Verify:
      return mldsa_verify(KeyKind::kMlDsa65, in, out, written);
    case ServiceId::kMlDsa87Verify:
      return mldsa_verify(KeyKind::kMlDsa87, in, out, written);

    case ServiceId::kMlKem512Keygen:
      return mlkem_keygen(KeyKind::kMlKem512, out, written);
    case ServiceId::kMlKem768Keygen:
      return mlkem_keygen(KeyKind::kMlKem768, out, written);
    case ServiceId::kMlKem1024Keygen:
      return mlkem_keygen(KeyKind::kMlKem1024, out, written);
    case ServiceId::kMlKem512Encaps:
      return mlkem_encaps(KeyKind::kMlKem512, in, out, written);
    case ServiceId::kMlKem768Encaps:
      return mlkem_encaps(KeyKind::kMlKem768, in, out, written);
    case ServiceId::kMlKem1024Encaps:
      return mlkem_encaps(KeyKind::kMlKem1024, in, out, written);
    case ServiceId::kMlKem512Decaps:
      return mlkem_decaps(KeyKind::kMlKem512, in, out, written);
    case ServiceId::kMlKem768Decaps:
      return mlkem_decaps(KeyKind::kMlKem768, in, out, written);
    case ServiceId::kMlKem1024Decaps:
      return mlkem_decaps(KeyKind::kMlKem1024, in, out, written);

    case ServiceId::kSlhDsaKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsa128f, out, written);
    case ServiceId::kSlhDsaSign:
      return slhdsa_sign(KeyKind::kSlhDsa128f, in, out, written);
    case ServiceId::kSlhDsaVerify:
      return slhdsa_verify(KeyKind::kSlhDsa128f, in, out, written);
    case ServiceId::kSlhDsaSha2_128fHashSign:
      return slhdsa_hash_sign(in, out, written);
    case ServiceId::kSlhDsaSha2_128fHashVerify:
      return slhdsa_hash_verify(in, out, written);
    case ServiceId::kSlhDsaSha2_128sKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsa128s, out, written);
    case ServiceId::kSlhDsaSha2_128sSign:
      return slhdsa_sign(KeyKind::kSlhDsa128s, in, out, written);
    case ServiceId::kSlhDsaSha2_128sVerify:
      return slhdsa_verify(KeyKind::kSlhDsa128s, in, out, written);
    case ServiceId::kSlhDsaSha2_192sKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsa192s, out, written);
    case ServiceId::kSlhDsaSha2_192sSign:
      return slhdsa_sign(KeyKind::kSlhDsa192s, in, out, written);
    case ServiceId::kSlhDsaSha2_192sVerify:
      return slhdsa_verify(KeyKind::kSlhDsa192s, in, out, written);
    case ServiceId::kSlhDsaSha2_192fKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsa192f, out, written);
    case ServiceId::kSlhDsaSha2_192fSign:
      return slhdsa_sign(KeyKind::kSlhDsa192f, in, out, written);
    case ServiceId::kSlhDsaSha2_192fVerify:
      return slhdsa_verify(KeyKind::kSlhDsa192f, in, out, written);
    case ServiceId::kSlhDsaSha2_256sKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsa256s, out, written);
    case ServiceId::kSlhDsaSha2_256sSign:
      return slhdsa_sign(KeyKind::kSlhDsa256s, in, out, written);
    case ServiceId::kSlhDsaSha2_256sVerify:
      return slhdsa_verify(KeyKind::kSlhDsa256s, in, out, written);
    case ServiceId::kSlhDsaSha2_256fKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsa256f, out, written);
    case ServiceId::kSlhDsaSha2_256fSign:
      return slhdsa_sign(KeyKind::kSlhDsa256f, in, out, written);
    case ServiceId::kSlhDsaSha2_256fVerify:
      return slhdsa_verify(KeyKind::kSlhDsa256f, in, out, written);
    case ServiceId::kSlhDsaShake128sKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsaShake128s, out, written);
    case ServiceId::kSlhDsaShake128sSign:
      return slhdsa_sign(KeyKind::kSlhDsaShake128s, in, out, written);
    case ServiceId::kSlhDsaShake128sVerify:
      return slhdsa_verify(KeyKind::kSlhDsaShake128s, in, out, written);
    case ServiceId::kSlhDsaShake128fKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsaShake128f, out, written);
    case ServiceId::kSlhDsaShake128fSign:
      return slhdsa_sign(KeyKind::kSlhDsaShake128f, in, out, written);
    case ServiceId::kSlhDsaShake128fVerify:
      return slhdsa_verify(KeyKind::kSlhDsaShake128f, in, out, written);
    case ServiceId::kSlhDsaShake192sKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsaShake192s, out, written);
    case ServiceId::kSlhDsaShake192sSign:
      return slhdsa_sign(KeyKind::kSlhDsaShake192s, in, out, written);
    case ServiceId::kSlhDsaShake192sVerify:
      return slhdsa_verify(KeyKind::kSlhDsaShake192s, in, out, written);
    case ServiceId::kSlhDsaShake192fKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsaShake192f, out, written);
    case ServiceId::kSlhDsaShake192fSign:
      return slhdsa_sign(KeyKind::kSlhDsaShake192f, in, out, written);
    case ServiceId::kSlhDsaShake192fVerify:
      return slhdsa_verify(KeyKind::kSlhDsaShake192f, in, out, written);
    case ServiceId::kSlhDsaShake256sKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsaShake256s, out, written);
    case ServiceId::kSlhDsaShake256sSign:
      return slhdsa_sign(KeyKind::kSlhDsaShake256s, in, out, written);
    case ServiceId::kSlhDsaShake256sVerify:
      return slhdsa_verify(KeyKind::kSlhDsaShake256s, in, out, written);
    case ServiceId::kSlhDsaShake256fKeygen:
      return slhdsa_keygen(KeyKind::kSlhDsaShake256f, out, written);
    case ServiceId::kSlhDsaShake256fSign:
      return slhdsa_sign(KeyKind::kSlhDsaShake256f, in, out, written);
    case ServiceId::kSlhDsaShake256fVerify:
      return slhdsa_verify(KeyKind::kSlhDsaShake256f, in, out, written);

    case ServiceId::kFnDsa512Keygen:
      return fndsa_keygen(KeyKind::kFnDsa512, out, written);
    case ServiceId::kFnDsa512Sign:
      return fndsa_sign(KeyKind::kFnDsa512, in, out, written);
    case ServiceId::kFnDsa512Verify:
      return fndsa_verify(KeyKind::kFnDsa512, in, out, written);
    case ServiceId::kFnDsa1024Keygen:
      return fndsa_keygen(KeyKind::kFnDsa1024, out, written);
    case ServiceId::kFnDsa1024Sign:
      return fndsa_sign(KeyKind::kFnDsa1024, in, out, written);
    case ServiceId::kFnDsa1024Verify:
      return fndsa_verify(KeyKind::kFnDsa1024, in, out, written);

    case ServiceId::kHqc128Keygen:
      return hqc_keygen(KeyKind::kHqc128, out, written);
    case ServiceId::kHqc128Encaps:
      return hqc_encaps(KeyKind::kHqc128, in, out, written);
    case ServiceId::kHqc128Decaps:
      return hqc_decaps(KeyKind::kHqc128, in, out, written);
    case ServiceId::kHqc192Keygen:
      return hqc_keygen(KeyKind::kHqc192, out, written);
    case ServiceId::kHqc192Encaps:
      return hqc_encaps(KeyKind::kHqc192, in, out, written);
    case ServiceId::kHqc192Decaps:
      return hqc_decaps(KeyKind::kHqc192, in, out, written);
    case ServiceId::kHqc256Keygen:
      return hqc_keygen(KeyKind::kHqc256, out, written);
    case ServiceId::kHqc256Encaps:
      return hqc_encaps(KeyKind::kHqc256, in, out, written);
    case ServiceId::kHqc256Decaps:
      return hqc_decaps(KeyKind::kHqc256, in, out, written);

    case ServiceId::kLmsVerify:
      return lms_verify(in, out, written);
    case ServiceId::kHssVerify:
      return hss_verify(in, out, written);

    case ServiceId::kKeyExportPublic:
      return key_export_public(in, out, written);
    case ServiceId::kKeyRelease:
      return key_release(in, out, written);

    case ServiceId::kLmsSign:
      // HSS/LMS signing is never exposed (no PQCore sign ABI; HSS P0 rule).
      return Error::kUnsupported;
    case ServiceId::kTestEcho:
      return Error::kUnsupported;
  }
  return Error::kUnsupported;
}

Result<void> PqcoreKeyService::mldsa_keygen(KeyKind kind, ByteSpan out,
                                            u32& written) noexcept {
  const MldsaParams params = mldsa_params(kind);
  if (params.keygen == nullptr) {
    return Error::kNotInitialized;
  }
  if (out.size() < kHandleBytes + params.public_key_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, KeyVault::kMaxSecretBytes> secret{};
  abi::PqcoreBuffer public_key{out.data() + kHandleBytes,
                               params.public_key_bytes, 0U};
  abi::PqcoreBuffer secret_key{secret.data(), params.secret_key_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.keygen(module_, public_key, secret_key, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(secret.data(), secret.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle =
      vault_->store(kind, ConstByteSpan(secret.data(), params.secret_key_bytes));
  secure_zeroize_bytes(secret.data(), secret.size());
  if (handle.is_err()) {
    return handle.error();
  }
  const Result<void> stored = store_public_key(
      handle.value(), kind,
      ConstByteSpan(out.data() + kHandleBytes, params.public_key_bytes));
  if (stored.is_err()) {
    static_cast<void>(vault_->release(handle.value()));
    return stored.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.public_key_bytes;
  return {};
}

Result<void> PqcoreKeyService::mldsa_sign(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept {
  const MldsaParams params = mldsa_params(kind);
  if (params.sign == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < kHandleBytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < params.signature_bytes) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const Result<ConstByteSpan> secret = vault_->secret(handle);
  if (secret.is_err()) {
    return secret.error();
  }
  const Result<KeyKind> stored_kind = vault_->kind(handle);
  if (stored_kind.is_err()) {
    return stored_kind.error();
  }
  if (stored_kind.value() != kind) {
    return Error::kInvalidArgument;  // typed handle, wrong algorithm
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  abi::PqcoreConstBuffer secret_key{
      secret.value().data(), static_cast<u32>(secret.value().size()), 0U};
  abi::PqcoreConstBuffer message{
      in.data() + kHandleBytes, static_cast<u32>(in.size() - kHandleBytes), 0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreBuffer signature{out.data(), params.signature_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.sign(module_, secret_key, message, context, signature, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return record_error(map_pqcore_error(error.code));
  }
  written = params.signature_bytes;
  return {};
}

Result<void> PqcoreKeyService::mldsa_verify(KeyKind kind, ConstByteSpan in,
                                            ByteSpan out, u32& written) noexcept {
  const MldsaParams params = mldsa_params(kind);
  if (params.verify == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < params.public_key_bytes + params.signature_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kStatusBytes) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer public_key{in.data(), params.public_key_bytes, 0U};
  abi::PqcoreConstBuffer signature{
      in.data() + params.public_key_bytes, params.signature_bytes, 0U};
  abi::PqcoreConstBuffer message{
      in.data() + params.public_key_bytes + params.signature_bytes,
      static_cast<u32>(in.size() - params.public_key_bytes -
                       params.signature_bytes),
      0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.verify(
      module_, public_key, message, context, signature, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    // A bad signature is an ordinary rejection, not a latched fault.
    return map_pqcore_error(error.code);
  }
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::mlkem_keygen(KeyKind kind, ByteSpan out,
                                            u32& written) noexcept {
  const MlkemParams params = mlkem_params(kind);
  if (params.keygen == nullptr) {
    return Error::kNotInitialized;
  }
  if (out.size() < kHandleBytes + params.encapsulation_key_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, KeyVault::kMaxSecretBytes> secret{};
  abi::PqcoreBuffer encapsulation_key{out.data() + kHandleBytes,
                                      params.encapsulation_key_bytes, 0U};
  abi::PqcoreBuffer decapsulation_key{secret.data(),
                                      params.decapsulation_key_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.keygen(
      module_, encapsulation_key, decapsulation_key, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(secret.data(), secret.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      kind, ConstByteSpan(secret.data(), params.decapsulation_key_bytes));
  secure_zeroize_bytes(secret.data(), secret.size());
  if (handle.is_err()) {
    return handle.error();
  }
  const Result<void> stored = store_public_key(
      handle.value(), kind,
      ConstByteSpan(out.data() + kHandleBytes, params.encapsulation_key_bytes));
  if (stored.is_err()) {
    static_cast<void>(vault_->release(handle.value()));
    return stored.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.encapsulation_key_bytes;
  return {};
}

Result<void> PqcoreKeyService::mlkem_encaps(KeyKind kind, ConstByteSpan in,
                                            ByteSpan out, u32& written) noexcept {
  const MlkemParams params = mlkem_params(kind);
  if (params.encaps == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() != params.encapsulation_key_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kHandleBytes + params.ciphertext_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, abi::kPqcoreMlkemSharedSecretBytes> shared{};
  abi::PqcoreConstBuffer encapsulation_key{
      in.data(), params.encapsulation_key_bytes, 0U};
  abi::PqcoreBuffer ciphertext{out.data() + kHandleBytes, params.ciphertext_bytes,
                               0U};
  abi::PqcoreBuffer shared_secret{shared.data(),
                                  abi::kPqcoreMlkemSharedSecretBytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.encaps(
      module_, encapsulation_key, ciphertext, shared_secret, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(shared.data(), shared.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      KeyKind::kSharedSecret,
      ConstByteSpan(shared.data(), abi::kPqcoreMlkemSharedSecretBytes));
  secure_zeroize_bytes(shared.data(), shared.size());
  if (handle.is_err()) {
    return handle.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.ciphertext_bytes;
  return {};
}

Result<void> PqcoreKeyService::mlkem_decaps(KeyKind kind, ConstByteSpan in,
                                            ByteSpan out, u32& written) noexcept {
  const MlkemParams params = mlkem_params(kind);
  if (params.decaps == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() != kHandleBytes + params.ciphertext_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kHandleBytes) {
    return Error::kInvalidLength;
  }
  const u32 key_handle = read_handle(in.data());
  const Result<ConstByteSpan> secret = vault_->secret(key_handle);
  if (secret.is_err()) {
    return secret.error();
  }
  const Result<KeyKind> stored_kind = vault_->kind(key_handle);
  if (stored_kind.is_err()) {
    return stored_kind.error();
  }
  if (stored_kind.value() != kind) {
    return Error::kInvalidArgument;  // not a decapsulation key of this set
  }
  std::array<u8, abi::kPqcoreMlkemSharedSecretBytes> shared{};
  abi::PqcoreConstBuffer decapsulation_key{
      secret.value().data(), static_cast<u32>(secret.value().size()), 0U};
  abi::PqcoreConstBuffer ciphertext{in.data() + kHandleBytes,
                                    params.ciphertext_bytes, 0U};
  abi::PqcoreBuffer shared_secret{shared.data(),
                                  abi::kPqcoreMlkemSharedSecretBytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.decaps(
      module_, decapsulation_key, ciphertext, shared_secret, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(shared.data(), shared.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      KeyKind::kSharedSecret,
      ConstByteSpan(shared.data(), abi::kPqcoreMlkemSharedSecretBytes));
  secure_zeroize_bytes(shared.data(), shared.size());
  if (handle.is_err()) {
    return handle.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes;
  return {};
}

Result<void> PqcoreKeyService::slhdsa_keygen(KeyKind kind, ByteSpan out,
                                             u32& written) noexcept {
  const SlhdsaParams params = slhdsa_params(kind);
  if (params.keygen == nullptr) {
    return Error::kNotInitialized;
  }
  if (out.size() < kHandleBytes + params.public_key_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, KeyVault::kMaxSecretBytes> secret{};
  abi::PqcoreBuffer public_key{out.data() + kHandleBytes,
                               params.public_key_bytes, 0U};
  abi::PqcoreBuffer secret_key{secret.data(), params.secret_key_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.keygen(module_, public_key, secret_key, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(secret.data(), secret.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      kind, ConstByteSpan(secret.data(), params.secret_key_bytes));
  secure_zeroize_bytes(secret.data(), secret.size());
  if (handle.is_err()) {
    return handle.error();
  }
  const Result<void> stored = store_public_key(
      handle.value(), kind,
      ConstByteSpan(out.data() + kHandleBytes, params.public_key_bytes));
  if (stored.is_err()) {
    static_cast<void>(vault_->release(handle.value()));
    return stored.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.public_key_bytes;
  return {};
}

Result<void> PqcoreKeyService::slhdsa_sign(KeyKind kind, ConstByteSpan in,
                                           ByteSpan out,
                                           u32& written) noexcept {
  const SlhdsaParams params = slhdsa_params(kind);
  if (params.sign == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < kHandleBytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < params.signature_bytes) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const Result<ConstByteSpan> secret = vault_->secret(handle);
  if (secret.is_err()) {
    return secret.error();
  }
  const Result<KeyKind> stored_kind = vault_->kind(handle);
  if (stored_kind.is_err()) {
    return stored_kind.error();
  }
  if (stored_kind.value() != kind) {
    return Error::kInvalidArgument;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  abi::PqcoreConstBuffer secret_key{
      secret.value().data(), static_cast<u32>(secret.value().size()), 0U};
  abi::PqcoreConstBuffer message{
      in.data() + kHandleBytes, static_cast<u32>(in.size() - kHandleBytes), 0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreBuffer signature{out.data(), params.signature_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.sign(module_, secret_key, message, context, signature, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return record_error(map_pqcore_error(error.code));
  }
  written = params.signature_bytes;
  return {};
}

Result<void> PqcoreKeyService::slhdsa_verify(KeyKind kind, ConstByteSpan in,
                                             ByteSpan out,
                                             u32& written) noexcept {
  const SlhdsaParams params = slhdsa_params(kind);
  if (params.verify == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < params.public_key_bytes + params.signature_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kStatusBytes) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer public_key{in.data(), params.public_key_bytes, 0U};
  abi::PqcoreConstBuffer signature{
      in.data() + params.public_key_bytes, params.signature_bytes, 0U};
  abi::PqcoreConstBuffer message{
      in.data() + params.public_key_bytes + params.signature_bytes,
      static_cast<u32>(in.size() - params.public_key_bytes -
                       params.signature_bytes),
      0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.verify(
      module_, public_key, message, context, signature, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error.code);
  }
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::slhdsa_hash_sign(ConstByteSpan in, ByteSpan out,
                                                u32& written) noexcept {
  // Input: handle u32 || prehash_oid_last u8 || message
  if (api_ == nullptr || api_->slhdsa128f_hash_sign == nullptr) {
    return Error::kNotInitialized;
  }
  constexpr u32 kParamsPk = abi::kPqcoreSlhdsa128fPublicKeyBytes;
  constexpr u32 kParamsSk = abi::kPqcoreSlhdsa128fSecretKeyBytes;
  constexpr u32 kParamsSig = abi::kPqcoreSlhdsa128fSignatureBytes;
  (void)kParamsPk;
  (void)kParamsSk;
  if (in.size() < kHandleBytes + 1U) {
    return Error::kInvalidLength;
  }
  if (out.size() < kParamsSig) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const u8 prehash_oid_last = in[kHandleBytes];
  const Result<ConstByteSpan> secret = vault_->secret(handle);
  if (secret.is_err()) {
    return secret.error();
  }
  const Result<KeyKind> stored_kind = vault_->kind(handle);
  if (stored_kind.is_err()) {
    return stored_kind.error();
  }
  if (stored_kind.value() != KeyKind::kSlhDsa128f) {
    return Error::kInvalidArgument;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  abi::PqcoreConstBuffer secret_key{
      secret.value().data(), static_cast<u32>(secret.value().size()), 0U};
  abi::PqcoreConstBuffer message{
      in.data() + kHandleBytes + 1U,
      static_cast<u32>(in.size() - kHandleBytes - 1U), 0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreBuffer signature{out.data(), kParamsSig, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = api_->slhdsa128f_hash_sign(
      module_, secret_key, message, context, prehash_oid_last, signature,
      &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return record_error(map_pqcore_error(error.code));
  }
  written = kParamsSig;
  return {};
}

Result<void> PqcoreKeyService::slhdsa_hash_verify(ConstByteSpan in,
                                                  ByteSpan out,
                                                  u32& written) noexcept {
  // Input: public_key || signature || prehash_oid_last u8 || message
  if (api_ == nullptr || api_->slhdsa128f_hash_verify == nullptr) {
    return Error::kNotInitialized;
  }
  constexpr u32 kPk = abi::kPqcoreSlhdsa128fPublicKeyBytes;
  constexpr u32 kSig = abi::kPqcoreSlhdsa128fSignatureBytes;
  if (in.size() < kPk + kSig + 1U) {
    return Error::kInvalidLength;
  }
  if (out.size() < kStatusBytes) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer public_key{in.data(), kPk, 0U};
  abi::PqcoreConstBuffer signature{in.data() + kPk, kSig, 0U};
  const u8 prehash_oid_last = in[kPk + kSig];
  abi::PqcoreConstBuffer message{
      in.data() + kPk + kSig + 1U,
      static_cast<u32>(in.size() - (kPk + kSig + 1U)), 0U};
  abi::PqcoreConstBuffer context{nullptr, 0U, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = api_->slhdsa128f_hash_verify(
      module_, public_key, message, context, prehash_oid_last, signature,
      &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error.code);
  }
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::fndsa_keygen(KeyKind kind, ByteSpan out,
                                            u32& written) noexcept {
  const FndsaParams params = fndsa_params(kind);
  if (params.keygen == nullptr) {
    return Error::kNotInitialized;
  }
  if (out.size() < kHandleBytes + params.public_key_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, KeyVault::kMaxSecretBytes> secret{};
  abi::PqcoreBuffer public_key{out.data() + kHandleBytes,
                               params.public_key_bytes, 0U};
  abi::PqcoreBuffer secret_key{secret.data(), params.secret_key_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.keygen(module_, public_key, secret_key, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(secret.data(), secret.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle =
      vault_->store(kind, ConstByteSpan(secret.data(), params.secret_key_bytes));
  secure_zeroize_bytes(secret.data(), secret.size());
  if (handle.is_err()) {
    return handle.error();
  }
  const Result<void> stored = store_public_key(
      handle.value(), kind,
      ConstByteSpan(out.data() + kHandleBytes, params.public_key_bytes));
  if (stored.is_err()) {
    static_cast<void>(vault_->release(handle.value()));
    return stored.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.public_key_bytes;
  return {};
}

Result<void> PqcoreKeyService::fndsa_sign(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept {
  const FndsaParams params = fndsa_params(kind);
  if (params.sign == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < kHandleBytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < params.signature_bytes) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const Result<ConstByteSpan> secret = vault_->secret(handle);
  if (secret.is_err()) {
    return secret.error();
  }
  const Result<KeyKind> stored_kind = vault_->kind(handle);
  if (stored_kind.is_err()) {
    return stored_kind.error();
  }
  if (stored_kind.value() != kind) {
    return Error::kInvalidArgument;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  abi::PqcoreConstBuffer secret_key{
      secret.value().data(), static_cast<u32>(secret.value().size()), 0U};
  abi::PqcoreConstBuffer message{
      in.data() + kHandleBytes, static_cast<u32>(in.size() - kHandleBytes), 0U};
  abi::PqcoreBuffer signature{out.data(), params.signature_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.sign(module_, secret_key, message, signature, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return record_error(map_pqcore_error(error.code));
  }
  written = params.signature_bytes;
  return {};
}

Result<void> PqcoreKeyService::fndsa_verify(KeyKind kind, ConstByteSpan in,
                                            ByteSpan out,
                                            u32& written) noexcept {
  const FndsaParams params = fndsa_params(kind);
  if (params.verify == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() < params.public_key_bytes + params.signature_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kStatusBytes) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer public_key{in.data(), params.public_key_bytes, 0U};
  abi::PqcoreConstBuffer message{
      in.data() + params.public_key_bytes,
      static_cast<u32>(in.size() - params.public_key_bytes -
                       params.signature_bytes),
      0U};
  abi::PqcoreConstBuffer signature{
      in.data() + params.public_key_bytes +
          (in.size() - params.public_key_bytes - params.signature_bytes),
      params.signature_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      params.verify(module_, public_key, message, signature, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error.code);
  }
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::hqc_keygen(KeyKind kind, ByteSpan out,
                                          u32& written) noexcept {
  const HqcParams params = hqc_params(kind);
  if (params.keygen == nullptr) {
    return Error::kNotInitialized;
  }
  if (out.size() < kHandleBytes + params.encapsulation_key_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, KeyVault::kMaxSecretBytes> secret{};
  abi::PqcoreBuffer encapsulation_key{out.data() + kHandleBytes,
                                      params.encapsulation_key_bytes, 0U};
  abi::PqcoreBuffer decapsulation_key{secret.data(),
                                      params.decapsulation_key_bytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.keygen(
      module_, encapsulation_key, decapsulation_key, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(secret.data(), secret.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      kind, ConstByteSpan(secret.data(), params.decapsulation_key_bytes));
  secure_zeroize_bytes(secret.data(), secret.size());
  if (handle.is_err()) {
    return handle.error();
  }
  const Result<void> stored = store_public_key(
      handle.value(), kind,
      ConstByteSpan(out.data() + kHandleBytes, params.encapsulation_key_bytes));
  if (stored.is_err()) {
    static_cast<void>(vault_->release(handle.value()));
    return stored.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.encapsulation_key_bytes;
  return {};
}

Result<void> PqcoreKeyService::hqc_encaps(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept {
  const HqcParams params = hqc_params(kind);
  if (params.encaps == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() != params.encapsulation_key_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kHandleBytes + params.ciphertext_bytes) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  std::array<u8, abi::kPqcoreMlkemSharedSecretBytes> shared{};
  abi::PqcoreConstBuffer encapsulation_key{
      in.data(), params.encapsulation_key_bytes, 0U};
  abi::PqcoreBuffer ciphertext{out.data() + kHandleBytes, params.ciphertext_bytes,
                               0U};
  abi::PqcoreBuffer shared_secret{shared.data(),
                                  abi::kPqcoreMlkemSharedSecretBytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.encaps(
      module_, encapsulation_key, ciphertext, shared_secret, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(shared.data(), shared.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      KeyKind::kSharedSecret,
      ConstByteSpan(shared.data(), abi::kPqcoreMlkemSharedSecretBytes));
  secure_zeroize_bytes(shared.data(), shared.size());
  if (handle.is_err()) {
    return handle.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes + params.ciphertext_bytes;
  return {};
}

Result<void> PqcoreKeyService::hqc_decaps(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept {
  const HqcParams params = hqc_params(kind);
  if (params.decaps == nullptr) {
    return Error::kNotInitialized;
  }
  if (in.size() != kHandleBytes + params.ciphertext_bytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kHandleBytes) {
    return Error::kInvalidLength;
  }
  const u32 key_handle = read_handle(in.data());
  const Result<ConstByteSpan> secret = vault_->secret(key_handle);
  if (secret.is_err()) {
    return secret.error();
  }
  const Result<KeyKind> stored_kind = vault_->kind(key_handle);
  if (stored_kind.is_err()) {
    return stored_kind.error();
  }
  if (stored_kind.value() != kind) {
    return Error::kInvalidArgument;
  }
  std::array<u8, abi::kPqcoreMlkemSharedSecretBytes> shared{};
  abi::PqcoreConstBuffer decapsulation_key{
      secret.value().data(), static_cast<u32>(secret.value().size()), 0U};
  abi::PqcoreConstBuffer ciphertext{in.data() + kHandleBytes,
                                    params.ciphertext_bytes, 0U};
  abi::PqcoreBuffer shared_secret{shared.data(),
                                  abi::kPqcoreMlkemSharedSecretBytes, 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = params.decaps(
      module_, decapsulation_key, ciphertext, shared_secret, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    secure_zeroize_bytes(shared.data(), shared.size());
    return record_error(map_pqcore_error(error.code));
  }
  const Result<u32> handle = vault_->store(
      KeyKind::kSharedSecret,
      ConstByteSpan(shared.data(), abi::kPqcoreMlkemSharedSecretBytes));
  secure_zeroize_bytes(shared.data(), shared.size());
  if (handle.is_err()) {
    return handle.error();
  }
  write_handle(out.data(), handle.value());
  written = kHandleBytes;
  return {};
}

Result<void> PqcoreKeyService::hash_digest(ServiceId id, ConstByteSpan in,
                                           ByteSpan out,
                                           u32& written) noexcept {
  abi::PqcoreServiceOutput service{};
  abi::PqcoreError error{abi::kPqcoreUnsupported, 0U};
  u32 need = 0U;
  if (id == ServiceId::kSha256) {
    need = 32U;
    if (out.size() < need || api_->module_sha256 == nullptr) return Error::kInvalidLength;
    error = api_->module_sha256(module_, in.data(), static_cast<u32>(in.size()), out.data(), &service);
  } else if (id == ServiceId::kSha3_256) {
    need = 32U;
    if (out.size() < need || api_->module_sha3_256 == nullptr) return Error::kInvalidLength;
    error = api_->module_sha3_256(module_, in.data(), static_cast<u32>(in.size()), out.data(), &service);
  } else if (id == ServiceId::kShake128 || id == ServiceId::kShake256) {
    // Input: out_len u32 LE || message
    if (in.size() < 4U) return Error::kInvalidLength;
    need = read_le32(in.data());
    if (need == 0U || out.size() < need) return Error::kInvalidLength;
    const u8* msg = in.data() + 4U;
    const u32 msg_len = static_cast<u32>(in.size() - 4U);
    if (id == ServiceId::kShake128) {
      if (api_->module_shake128 == nullptr) return Error::kNotInitialized;
      error = api_->module_shake128(module_, msg, msg_len, out.data(), need, &service);
    } else {
      if (api_->module_shake256 == nullptr) return Error::kNotInitialized;
      error = api_->module_shake256(module_, msg, msg_len, out.data(), need, &service);
    }
  } else {
    return Error::kUnsupported;
  }
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error.code);
  }
  written = need;
  return {};
}

Result<void> PqcoreKeyService::random_bytes(ConstByteSpan in, ByteSpan out,
                                            u32& written) noexcept {
  // Input: out_len u32 LE (or empty => fill whole out buffer up to caller-chosen size).
  u32 need = static_cast<u32>(out.size());
  if (in.size() == 4U) {
    need = read_le32(in.data());
  } else if (in.size() != 0U) {
    return Error::kInvalidLength;
  }
  if (need == 0U || out.size() < need) {
    return Error::kInvalidLength;
  }
  const Result<void> entropy = declare_entropy();
  if (entropy.is_err()) {
    return entropy;
  }
  if (api_->module_random_bytes == nullptr) {
    return Error::kNotInitialized;
  }
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error =
      api_->module_random_bytes(module_, out.data(), need, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return record_error(map_pqcore_error(error.code));
  }
  written = need;
  return {};
}

Result<void> PqcoreKeyService::lms_verify(ConstByteSpan in, ByteSpan out,
                                          u32& written) noexcept {
  // Input: pk_len u32 LE || sig_len u32 LE || pk || sig || message
  if (api_ == nullptr || api_->lms_verify == nullptr) return Error::kNotInitialized;
  if (in.size() < 8U || out.size() < kStatusBytes) return Error::kInvalidLength;
  const u32 pk_len = read_le32(in.data());
  const u32 sig_len = read_le32(in.data() + 4U);
  if (in.size() < 8U + static_cast<usize>(pk_len) + static_cast<usize>(sig_len)) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer pk{in.data() + 8U, pk_len, 0U};
  abi::PqcoreConstBuffer sig{in.data() + 8U + pk_len, sig_len, 0U};
  abi::PqcoreConstBuffer msg{in.data() + 8U + pk_len + sig_len,
                             static_cast<u32>(in.size() - 8U - pk_len - sig_len), 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = api_->lms_verify(module_, pk, msg, sig, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error.code);
  }
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::hss_verify(ConstByteSpan in, ByteSpan out,
                                          u32& written) noexcept {
  // Input: pk_len u32 LE || sig_len u32 LE || pk || sig || message
  if (api_ == nullptr || api_->hss_verify == nullptr) return Error::kNotInitialized;
  if (in.size() < 8U || out.size() < kStatusBytes) return Error::kInvalidLength;
  const u32 pk_len = read_le32(in.data());
  const u32 sig_len = read_le32(in.data() + 4U);
  if (in.size() < 8U + static_cast<usize>(pk_len) + static_cast<usize>(sig_len)) {
    return Error::kInvalidLength;
  }
  abi::PqcoreConstBuffer pk{in.data() + 8U, pk_len, 0U};
  abi::PqcoreConstBuffer sig{in.data() + 8U + pk_len, sig_len, 0U};
  abi::PqcoreConstBuffer msg{in.data() + 8U + pk_len + sig_len,
                             static_cast<u32>(in.size() - 8U - pk_len - sig_len), 0U};
  abi::PqcoreServiceOutput service{};
  const abi::PqcoreError error = api_->hss_verify(module_, pk, msg, sig, &service);
  last_indicator_ = service.indicator;
  if (error.code != abi::kPqcoreOk) {
    return map_pqcore_error(error.code);
  }
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::key_export_public(ConstByteSpan in, ByteSpan out,
                                                 u32& written) noexcept {
  if (in.size() != kHandleBytes) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const Result<ConstByteSpan> stored = public_key(handle);
  if (stored.is_err()) {
    return stored.error();
  }
  if (out.size() < stored.value().size()) {
    return Error::kInvalidLength;
  }
  for (usize index = 0U; index < stored.value().size(); ++index) {
    out[index] = stored.value()[index];
  }
  written = static_cast<u32>(stored.value().size());
  return {};
}

Result<void> PqcoreKeyService::key_release(ConstByteSpan in, ByteSpan out,
                                           u32& written) noexcept {
  if (in.size() != kHandleBytes) {
    return Error::kInvalidLength;
  }
  if (out.size() < kStatusBytes) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_handle(in.data());
  const Result<void> released = vault_->release(handle);
  if (released.is_err()) {
    return released.error();
  }
  release_public_key(handle);
  out[0] = 0U;
  written = kStatusBytes;
  return {};
}

Result<void> PqcoreKeyService::store_public_key(
    u32 handle, KeyKind kind, ConstByteSpan public_key_in) noexcept {
  if (handle == 0U) {
    return Error::kInvalidArgument;
  }
  if (public_key_in.empty() || public_key_in.size() != public_key_bytes(kind)) {
    return Error::kInvalidLength;
  }
  usize slot = KeyVault::kSlots;
  for (usize index = 0U; index < public_handles_.size(); ++index) {
    if (public_handles_[index] == 0U) {
      slot = index;
      break;
    }
  }
  if (slot == KeyVault::kSlots) {
    return Error::kOutOfRange;
  }
  for (usize index = 0U; index < public_key_in.size(); ++index) {
    public_keys_[slot][index] = public_key_in[index];
  }
  public_lengths_[slot] = static_cast<u32>(public_key_in.size());
  public_handles_[slot] = handle;
  return {};
}

Result<ConstByteSpan> PqcoreKeyService::public_key(u32 handle) const noexcept {
  if (handle == 0U) {
    return Error::kInvalidArgument;
  }
  for (usize slot = 0U; slot < public_handles_.size(); ++slot) {
    if (public_handles_[slot] == handle) {
      return ConstByteSpan(public_keys_[slot].data(), public_lengths_[slot]);
    }
  }
  return Error::kNotFound;
}

void PqcoreKeyService::release_public_key(u32 handle) noexcept {
  for (usize slot = 0U; slot < public_handles_.size(); ++slot) {
    if (handle != 0U && public_handles_[slot] == handle) {
      secure_zeroize_bytes(public_keys_[slot].data(),
                           public_keys_[slot].size());
      public_lengths_[slot] = 0U;
      public_handles_[slot] = 0U;
      return;
    }
  }
}

}  // namespace crypto
}  // namespace pqfw
