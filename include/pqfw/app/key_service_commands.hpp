#ifndef PQFW_APP_KEY_SERVICE_COMMANDS_HPP
#define PQFW_APP_KEY_SERVICE_COMMANDS_HPP

// Transport commands for the key service.
//
// Every command goes through crypto::CryptoService over the bound
// PqcoreKeyService, never straight to the engine. Secrets stay in the
// KeyVault: a command receives or returns a 32-bit handle, plus public data
// (public/encapsulation key, signature, ciphertext) only. A handle is
// validated against the vault on every use, so a handle of the wrong kind
// (for example a shared secret used as a signing key) is refused.
//
// Command bodies are little-endian like the crypto service ABI (the frame
// header is the big-endian part):
//
//   0x0010 keygen        kind u8                              -> handle u32 || public key
//   0x0011 sign          handle u32 || message                -> signature
//   0x0012 verify        kind u8 || public key || signature || message
//                                                             -> status byte (0)
//   0x0013 export-public handle u32                           -> public key
//   0x0014 kem-encaps    kind u8 || encapsulation key          -> handle u32 || ciphertext
//   0x0015 kem-decaps    handle u32 || ciphertext             -> handle u32
//   0x0016 key-release   handle u32                           -> status byte (0)
//   0x0017 hash          selector u8 || payload               -> digest
//   0x0018 random        out_len u32 LE (or empty)            -> random bytes
//   0x0019 lms-verify    pk_len u32||sig_len u32||pk||sig||msg -> status byte (0)
//   0x001A hss-verify    pk_len u32||sig_len u32||pk||sig||msg -> status byte (0)
//
// kind: 1=ML-DSA-65,2=ML-DSA-87,3=ML-KEM-768,4=shared-secret(internal),
// 5=ML-DSA-44,6=ML-KEM-512,7=ML-KEM-1024,8=SLH-DSA-SHA2-128f,
// 9=SLH-128s,10=SLH-192s,11=SLH-192f,12=SLH-256s,13=SLH-256f,
// 14=SLH-SHAKE-128s,15=SLH-SHAKE-128f,16=SLH-SHAKE-192s,17=SLH-SHAKE-192f,
// 18=SLH-SHAKE-256s,19=SLH-SHAKE-256f,20=FN-DSA-512,21=FN-DSA-1024,
// 22=HQC-128,23=HQC-192,24=HQC-256. (LMS/HSS signing never exposed.)
//
// The session's ReplayWindow runs before dispatch, so every command above is
// covered by the same replay and rollback policy as echo/version/quote.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/pqcore_key_service.hpp"
#include "pqfw/protocol/command_router.hpp"

namespace pqfw {
namespace app {

inline constexpr protocol::CommandId kCommandKeygen = 0x0010U;
inline constexpr protocol::CommandId kCommandSign = 0x0011U;
inline constexpr protocol::CommandId kCommandVerify = 0x0012U;
inline constexpr protocol::CommandId kCommandExportPublic = 0x0013U;
inline constexpr protocol::CommandId kCommandKemEncaps = 0x0014U;
inline constexpr protocol::CommandId kCommandKemDecaps = 0x0015U;
inline constexpr protocol::CommandId kCommandKeyRelease = 0x0016U;
// Stateless services (no vault handle). Added without renumbering existing IDs.
inline constexpr protocol::CommandId kCommandHash = 0x0017U;
inline constexpr protocol::CommandId kCommandRandom = 0x0018U;
inline constexpr protocol::CommandId kCommandLmsVerify = 0x0019U;
inline constexpr protocol::CommandId kCommandHssVerify = 0x001AU;

class KeyServiceCommands {
 public:
  static constexpr usize kCommandCount = 11U;

  constexpr KeyServiceCommands() noexcept : service_(nullptr), vault_(nullptr),
                                            contexts_{} {}

  KeyServiceCommands(const KeyServiceCommands&) = delete;
  KeyServiceCommands& operator=(const KeyServiceCommands&) = delete;
  KeyServiceCommands(KeyServiceCommands&&) = delete;
  KeyServiceCommands& operator=(KeyServiceCommands&&) = delete;
  ~KeyServiceCommands() = default;

  // Binds the backend and the vault. A second bind of a different pair is
  // allowed (bring-up reconfiguration); the commands never keep a raw key.
  [[nodiscard]] Result<void> bind(crypto::PqcoreKeyService& service,
                                 crypto::KeyVault& vault) noexcept;

  // Zeroizes every key (reset/tamper path).
  void zeroize_all() noexcept;

  [[nodiscard]] Result<void> register_commands(
      protocol::CommandRouter& router) noexcept;

  [[nodiscard]] bool bound() const noexcept {
    return service_ != nullptr && vault_ != nullptr;
  }

 private:
  struct CommandContext {
    KeyServiceCommands* owner;
    protocol::CommandId id;
  };

  [[nodiscard]] static Result<u32> dispatch_command(
      void* context, ConstByteSpan request, ByteSpan response) noexcept;

  [[nodiscard]] Result<u32> dispatch(protocol::CommandId id,
                                    ConstByteSpan request,
                                    ByteSpan response) noexcept;

  [[nodiscard]] Result<u32> keygen(ConstByteSpan request,
                                  ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> sign(ConstByteSpan request,
                                ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> verify(ConstByteSpan request,
                                  ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> export_public(ConstByteSpan request,
                                         ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> kem_encaps(ConstByteSpan request,
                                      ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> kem_decaps(ConstByteSpan request,
                                      ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> key_release(ConstByteSpan request,
                                       ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> hash(ConstByteSpan request,
                                ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> random(ConstByteSpan request,
                                  ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> lms_verify(ConstByteSpan request,
                                      ByteSpan response) noexcept;
  [[nodiscard]] Result<u32> hss_verify(ConstByteSpan request,
                                      ByteSpan response) noexcept;

  crypto::PqcoreKeyService* service_;
  crypto::KeyVault* vault_;
  std::array<CommandContext, kCommandCount> contexts_;
};

}  // namespace app
}  // namespace pqfw

#endif  // PQFW_APP_KEY_SERVICE_COMMANDS_HPP
