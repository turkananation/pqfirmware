#include "pqfw/app/key_service_commands.hpp"

#include "pqfw/crypto/crypto_service.hpp"

namespace pqfw {
namespace app {

namespace {

using crypto::CryptoOutcome;
using crypto::CryptoService;
using crypto::KeyKind;
using crypto::ServiceId;

// Keygen accepts every key kind that PQCore's C ABI can generate. A shared
// secret is not a key pair and is refused.
Result<ServiceId> keygen_service(u8 kind) noexcept {
  switch (static_cast<KeyKind>(kind)) {
    case KeyKind::kMlDsa44: return ServiceId::kMlDsa44Keygen;
    case KeyKind::kMlDsa65: return ServiceId::kMlDsa65Keygen;
    case KeyKind::kMlDsa87: return ServiceId::kMlDsa87Keygen;
    case KeyKind::kMlKem512: return ServiceId::kMlKem512Keygen;
    case KeyKind::kMlKem768: return ServiceId::kMlKem768Keygen;
    case KeyKind::kMlKem1024: return ServiceId::kMlKem1024Keygen;
    case KeyKind::kSlhDsa128f: return ServiceId::kSlhDsaKeygen;
    case KeyKind::kSlhDsa128s: return ServiceId::kSlhDsaSha2_128sKeygen;
    case KeyKind::kSlhDsa192s: return ServiceId::kSlhDsaSha2_192sKeygen;
    case KeyKind::kSlhDsa192f: return ServiceId::kSlhDsaSha2_192fKeygen;
    case KeyKind::kSlhDsa256s: return ServiceId::kSlhDsaSha2_256sKeygen;
    case KeyKind::kSlhDsa256f: return ServiceId::kSlhDsaSha2_256fKeygen;
    case KeyKind::kSlhDsaShake128s: return ServiceId::kSlhDsaShake128sKeygen;
    case KeyKind::kSlhDsaShake128f: return ServiceId::kSlhDsaShake128fKeygen;
    case KeyKind::kSlhDsaShake192s: return ServiceId::kSlhDsaShake192sKeygen;
    case KeyKind::kSlhDsaShake192f: return ServiceId::kSlhDsaShake192fKeygen;
    case KeyKind::kSlhDsaShake256s: return ServiceId::kSlhDsaShake256sKeygen;
    case KeyKind::kSlhDsaShake256f: return ServiceId::kSlhDsaShake256fKeygen;
    case KeyKind::kFnDsa512: return ServiceId::kFnDsa512Keygen;
    case KeyKind::kFnDsa1024: return ServiceId::kFnDsa1024Keygen;
    case KeyKind::kHqc128: return ServiceId::kHqc128Keygen;
    case KeyKind::kHqc192: return ServiceId::kHqc192Keygen;
    case KeyKind::kHqc256: return ServiceId::kHqc256Keygen;
    case KeyKind::kSharedSecret:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      return Error::kInvalidArgument;
  }
  return Error::kUnsupported;
}

// Verify is stateless: the request names the signature algorithm.
Result<ServiceId> verify_service(u8 kind) noexcept {
  switch (static_cast<KeyKind>(kind)) {
    case KeyKind::kMlDsa44: return ServiceId::kMlDsa44Verify;
    case KeyKind::kMlDsa65: return ServiceId::kMlDsa65Verify;
    case KeyKind::kMlDsa87: return ServiceId::kMlDsa87Verify;
    case KeyKind::kSlhDsa128f: return ServiceId::kSlhDsaVerify; // SHA2-128f legacy wire id
    case KeyKind::kSlhDsa128s: return ServiceId::kSlhDsaSha2_128sVerify;
    case KeyKind::kSlhDsa192s: return ServiceId::kSlhDsaSha2_192sVerify;
    case KeyKind::kSlhDsa192f: return ServiceId::kSlhDsaSha2_192fVerify;
    case KeyKind::kSlhDsa256s: return ServiceId::kSlhDsaSha2_256sVerify;
    case KeyKind::kSlhDsa256f: return ServiceId::kSlhDsaSha2_256fVerify;
    case KeyKind::kSlhDsaShake128s: return ServiceId::kSlhDsaShake128sVerify;
    case KeyKind::kSlhDsaShake128f: return ServiceId::kSlhDsaShake128fVerify;
    case KeyKind::kSlhDsaShake192s: return ServiceId::kSlhDsaShake192sVerify;
    case KeyKind::kSlhDsaShake192f: return ServiceId::kSlhDsaShake192fVerify;
    case KeyKind::kSlhDsaShake256s: return ServiceId::kSlhDsaShake256sVerify;
    case KeyKind::kSlhDsaShake256f: return ServiceId::kSlhDsaShake256fVerify;
    case KeyKind::kFnDsa512: return ServiceId::kFnDsa512Verify;
    case KeyKind::kFnDsa1024: return ServiceId::kFnDsa1024Verify;
    case KeyKind::kMlKem512:
    case KeyKind::kMlKem768:
    case KeyKind::kMlKem1024:
    case KeyKind::kHqc128:
    case KeyKind::kHqc192:
    case KeyKind::kHqc256:
    case KeyKind::kSharedSecret:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      return Error::kInvalidArgument;
  }
  return Error::kUnsupported;
}

// Signing routes on the stored handle, never on a caller-supplied selector.
Result<ServiceId> sign_service(KeyKind kind) noexcept {
  switch (kind) {
    case KeyKind::kMlDsa44: return ServiceId::kMlDsa44Sign;
    case KeyKind::kMlDsa65: return ServiceId::kMlDsa65Sign;
    case KeyKind::kMlDsa87: return ServiceId::kMlDsa87Sign;
    case KeyKind::kSlhDsa128f: return ServiceId::kSlhDsaSign; // SHA2-128f legacy wire id
    case KeyKind::kSlhDsa128s: return ServiceId::kSlhDsaSha2_128sSign;
    case KeyKind::kSlhDsa192s: return ServiceId::kSlhDsaSha2_192sSign;
    case KeyKind::kSlhDsa192f: return ServiceId::kSlhDsaSha2_192fSign;
    case KeyKind::kSlhDsa256s: return ServiceId::kSlhDsaSha2_256sSign;
    case KeyKind::kSlhDsa256f: return ServiceId::kSlhDsaSha2_256fSign;
    case KeyKind::kSlhDsaShake128s: return ServiceId::kSlhDsaShake128sSign;
    case KeyKind::kSlhDsaShake128f: return ServiceId::kSlhDsaShake128fSign;
    case KeyKind::kSlhDsaShake192s: return ServiceId::kSlhDsaShake192sSign;
    case KeyKind::kSlhDsaShake192f: return ServiceId::kSlhDsaShake192fSign;
    case KeyKind::kSlhDsaShake256s: return ServiceId::kSlhDsaShake256sSign;
    case KeyKind::kSlhDsaShake256f: return ServiceId::kSlhDsaShake256fSign;
    case KeyKind::kFnDsa512: return ServiceId::kFnDsa512Sign;
    case KeyKind::kFnDsa1024: return ServiceId::kFnDsa1024Sign;
    case KeyKind::kMlKem512:
    case KeyKind::kMlKem768:
    case KeyKind::kMlKem1024:
    case KeyKind::kHqc128:
    case KeyKind::kHqc192:
    case KeyKind::kHqc256:
    case KeyKind::kSharedSecret:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      return Error::kInvalidArgument;
  }
  return Error::kUnsupported;
}

Result<ServiceId> encaps_service(u8 kind) noexcept {
  switch (static_cast<KeyKind>(kind)) {
    case KeyKind::kMlKem512: return ServiceId::kMlKem512Encaps;
    case KeyKind::kMlKem768: return ServiceId::kMlKem768Encaps;
    case KeyKind::kMlKem1024: return ServiceId::kMlKem1024Encaps;
    case KeyKind::kHqc128: return ServiceId::kHqc128Encaps;
    case KeyKind::kHqc192: return ServiceId::kHqc192Encaps;
    case KeyKind::kHqc256: return ServiceId::kHqc256Encaps;
    case KeyKind::kMlDsa44:
    case KeyKind::kMlDsa65:
    case KeyKind::kMlDsa87:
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
    case KeyKind::kSharedSecret:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      return Error::kInvalidArgument;
  }
  return Error::kUnsupported;
}

Result<ServiceId> decaps_service(KeyKind kind) noexcept {
  switch (kind) {
    case KeyKind::kMlKem512: return ServiceId::kMlKem512Decaps;
    case KeyKind::kMlKem768: return ServiceId::kMlKem768Decaps;
    case KeyKind::kMlKem1024: return ServiceId::kMlKem1024Decaps;
    case KeyKind::kHqc128: return ServiceId::kHqc128Decaps;
    case KeyKind::kHqc192: return ServiceId::kHqc192Decaps;
    case KeyKind::kHqc256: return ServiceId::kHqc256Decaps;
    case KeyKind::kMlDsa44:
    case KeyKind::kMlDsa65:
    case KeyKind::kMlDsa87:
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
    case KeyKind::kSharedSecret:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      return Error::kInvalidArgument;
  }
  return Error::kUnsupported;
}

}  // namespace

Result<void> KeyServiceCommands::bind(crypto::PqcoreKeyService& service,
                                      crypto::KeyVault& vault) noexcept {
  if (!vault.storage_bound()) {
    return Error::kInvalidArgument;
  }
  service_ = &service;
  vault_ = &vault;
  return {};
}

void KeyServiceCommands::zeroize_all() noexcept {
  if (service_ != nullptr) {
    service_->zeroize_all();
  } else if (vault_ != nullptr) {
    vault_->zeroize_all();
  }
}

Result<void> KeyServiceCommands::register_commands(
    protocol::CommandRouter& router) noexcept {
  constexpr std::array<protocol::CommandId, kCommandCount> ids = {
      kCommandKeygen,      kCommandSign,        kCommandVerify,
      kCommandExportPublic, kCommandKemEncaps, kCommandKemDecaps,
      kCommandKeyRelease,  kCommandHash,        kCommandRandom,
      kCommandLmsVerify,   kCommandHssVerify};
  for (usize index = 0U; index < ids.size(); ++index) {
    contexts_[index] = CommandContext{this, ids[index]};
    const Result<void> registered = router.register_handler(
        ids[index], &KeyServiceCommands::dispatch_command, &contexts_[index]);
    if (registered.is_err()) {
      return registered;
    }
  }
  return {};
}

Result<u32> KeyServiceCommands::dispatch_command(
    void* context, ConstByteSpan request, ByteSpan response) noexcept {
  auto* command = static_cast<CommandContext*>(context);
  if (command == nullptr || command->owner == nullptr) {
    return Error::kInvalidArgument;
  }
  return command->owner->dispatch(command->id, request, response);
}

Result<u32> KeyServiceCommands::dispatch(protocol::CommandId id,
                                         ConstByteSpan request,
                                         ByteSpan response) noexcept {
  if (!bound()) {
    return Error::kNotInitialized;
  }
  switch (id) {
    case kCommandKeygen:
      return keygen(request, response);
    case kCommandSign:
      return sign(request, response);
    case kCommandVerify:
      return verify(request, response);
    case kCommandExportPublic:
      return export_public(request, response);
    case kCommandKemEncaps:
      return kem_encaps(request, response);
    case kCommandKemDecaps:
      return kem_decaps(request, response);
    case kCommandKeyRelease:
      return key_release(request, response);
    default:
      return Error::kNotFound;
  }
}

Result<u32> KeyServiceCommands::keygen(ConstByteSpan request,
                                       ByteSpan response) noexcept {
  if (request.size() != 1U) {
    return Error::kInvalidLength;
  }
  const Result<ServiceId> id = keygen_service(request[0]);
  if (id.is_err()) {
    return id.error();
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(id.value(), ConstByteSpan(), response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

Result<u32> KeyServiceCommands::sign(ConstByteSpan request,
                                     ByteSpan response) noexcept {
  if (request.size() < 4U) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_le32(request.data());
  const Result<KeyKind> kind = vault_->kind(handle);
  if (kind.is_err()) {
    return kind.error();
  }
  const Result<ServiceId> id = sign_service(kind.value());
  if (id.is_err()) {
    return id.error();
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(id.value(), request, response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

Result<u32> KeyServiceCommands::verify(ConstByteSpan request,
                                       ByteSpan response) noexcept {
  if (request.size() < 1U) {
    return Error::kInvalidLength;
  }
  const Result<ServiceId> id = verify_service(request[0]);
  if (id.is_err()) {
    return id.error();
  }
  const Result<ConstByteSpan> body =
      request.subspan(1U, request.size() - 1U);
  if (body.is_err()) {
    return body.error();
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(id.value(), body.value(), response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

Result<u32> KeyServiceCommands::export_public(ConstByteSpan request,
                                              ByteSpan response) noexcept {
  if (request.size() != 4U) {
    return Error::kInvalidLength;
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(ServiceId::kKeyExportPublic, request, response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

Result<u32> KeyServiceCommands::kem_encaps(ConstByteSpan request,
                                           ByteSpan response) noexcept {
  if (request.size() < 1U) {
    return Error::kInvalidLength;
  }
  const Result<ServiceId> id = encaps_service(request[0]);
  if (id.is_err()) {
    return id.error();
  }
  const Result<ConstByteSpan> body =
      request.subspan(1U, request.size() - 1U);
  if (body.is_err()) {
    return body.error();
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(id.value(), body.value(), response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

Result<u32> KeyServiceCommands::kem_decaps(ConstByteSpan request,
                                           ByteSpan response) noexcept {
  if (request.size() < 4U) {
    return Error::kInvalidLength;
  }
  const u32 handle = read_le32(request.data());
  const Result<KeyKind> kind = vault_->kind(handle);
  if (kind.is_err()) {
    return kind.error();
  }
  const Result<ServiceId> id = decaps_service(kind.value());
  if (id.is_err()) {
    return id.error();
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(id.value(), request, response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

Result<u32> KeyServiceCommands::key_release(ConstByteSpan request,
                                            ByteSpan response) noexcept {
  if (request.size() != 4U) {
    return Error::kInvalidLength;
  }
  CryptoService crypto(*service_);
  const Result<CryptoOutcome> outcome =
      crypto.execute(ServiceId::kKeyRelease, request, response);
  if (outcome.is_err()) {
    return outcome.error();
  }
  return outcome.value().written;
}

}  // namespace app
}  // namespace pqfw
