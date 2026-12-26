#ifndef PQFW_CRYPTO_PQCORE_CRYPTO_BACKEND_HPP
#define PQFW_CRYPTO_PQCORE_CRYPTO_BACKEND_HPP

// PQCore-backed crypto service backend with typed key-slot handles.
//
// KeyVault owns the secret key material. It never hands out raw pointers: a
// caller gets a 32-bit handle that indexes a KeySlotTable entry and a bounded
// slice of the CSP storage the owner supplied. The secret storage is passed in
// as a span so the firmware can place it in the linker's CSP region while the
// vault metadata stays in ordinary RAM; `kStorageBytes` is checked against the
// configured CSP region at compile time.
//
// PqcoreKeyService routes every ML-DSA / ML-KEM / SLH-DSA operation that the
// PQCore C ABI actually exports, plus key management, through the engine
// table. Request/response layouts (little-endian, lengths are span sizes):
//
//   ML-DSA keygen (44/65/87)      in: empty
//                                out: handle u32 || public key
//   ML-DSA sign (44/65/87)        in: handle u32 || message
//                                out: signature
//   ML-DSA verify (44/65/87)      in: public key || signature || message
//                                out: one status byte (0 verified)
//   ML-KEM keygen (512/768/1024)  in: empty
//                                out: handle u32 || encapsulation key
//   ML-KEM encaps (512/768/1024)  in: encapsulation key
//                                out: handle u32 || ciphertext
//   ML-KEM decaps (512/768/1024)  in: handle u32 || ciphertext
//                                out: handle u32
//   SLH-DSA-128f keygen          in: empty
//                                out: handle u32 || public key
//   SLH-DSA-128f sign            in: handle u32 || message
//                                out: signature
//   SLH-DSA-128f verify          in: public key || signature || message
//                                out: one status byte (0 verified)
//   kKeyExportPublic             in: handle u32
//                                out: public key
//   kKeyRelease                  in: handle u32
//                                out: one status byte
//
// Secret keys, decapsulation keys and KEM shared secrets are written straight
// into the vault and every temporary is zeroized before returning, on success
// and on every error path. Only public data (public/encapsulation keys,
// signatures, ciphertexts) is ever written to a caller buffer.
//
// LMS/HSS signing is never wired: PQCore's C ABI exports verification only,
// and the HSS P0 rule defers any stateful signing service until remediation
// lands. LMS/HSS verify are exposed as stateless verification services (no
// secret key material, no vault handle). FN-DSA and HQC are exported by the
// authoritative PQCore C ABI; they are routed here but remain non-approved in
// service-indicator semantics (experimental). SLH-DSA covers all 12 FIPS 205
// parameter sets plus SHA2-128f hash-sign/hash-verify.
//
// Entropy is declared through the module before every randomized operation.
// A refused declaration (or a PQCore entropy failure) latches the service,
// zeroizes the vault and refuses every later request.

#include <array>

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/crypto_service.hpp"
#include "pqfw/crypto/key_slot_table.hpp"

namespace pqfw {
namespace crypto {

// Wire-selectable kinds keep their protocol values (1-8 stable): the command
// protocol sends these numbers. New kinds extend the range; provisioning-
// internal kinds start at 0x80 and are never accepted from the wire.
enum class KeyKind : u32 {
  kMlDsa65 = 1,
  kMlDsa87 = 2,
  kMlKem768 = 3,
  kSharedSecret = 4,
  kMlDsa44 = 5,
  kMlKem512 = 6,
  kMlKem1024 = 7,
  kSlhDsa128f = 8,   // SHA2-128f (legacy wire value kept)
  kSlhDsa128s = 9,
  kSlhDsa192s = 10,
  kSlhDsa192f = 11,
  kSlhDsa256s = 12,
  kSlhDsa256f = 13,
  kSlhDsaShake128s = 14,
  kSlhDsaShake128f = 15,
  kSlhDsaShake192s = 16,
  kSlhDsaShake192f = 17,
  kSlhDsaShake256s = 18,
  kSlhDsaShake256f = 19,
  kFnDsa512 = 20,
  kFnDsa1024 = 21,
  kHqc128 = 22,
  kHqc192 = 23,
  kHqc256 = 24,
  kJournalMac = 0x80,
  kKek = 0x81,
  kAttestation = 0x82,
};

// Public-data bytes associated with a key kind (0 when it has none).
constexpr usize public_key_bytes(KeyKind kind) noexcept {
  switch (kind) {
    case KeyKind::kMlDsa44:
      return static_cast<usize>(abi::kPqcoreMldsa44PublicKeyBytes);
    case KeyKind::kMlDsa65:
      return static_cast<usize>(abi::kPqcoreMldsa65PublicKeyBytes);
    case KeyKind::kMlDsa87:
      return static_cast<usize>(abi::kPqcoreMldsa87PublicKeyBytes);
    case KeyKind::kMlKem512:
      return static_cast<usize>(abi::kPqcoreMlkem512EncapsulationKeyBytes);
    case KeyKind::kMlKem768:
      return static_cast<usize>(abi::kPqcoreMlkem768EncapsulationKeyBytes);
    case KeyKind::kMlKem1024:
      return static_cast<usize>(abi::kPqcoreMlkem1024EncapsulationKeyBytes);
    case KeyKind::kSlhDsa128s:
      return static_cast<usize>(abi::kPqcoreSlhdsa128sPublicKeyBytes);
    case KeyKind::kSlhDsa128f:
      return static_cast<usize>(abi::kPqcoreSlhdsa128fPublicKeyBytes);
    case KeyKind::kSlhDsa192s:
      return static_cast<usize>(abi::kPqcoreSlhdsa192sPublicKeyBytes);
    case KeyKind::kSlhDsa192f:
      return static_cast<usize>(abi::kPqcoreSlhdsa192fPublicKeyBytes);
    case KeyKind::kSlhDsa256s:
      return static_cast<usize>(abi::kPqcoreSlhdsa256sPublicKeyBytes);
    case KeyKind::kSlhDsa256f:
      return static_cast<usize>(abi::kPqcoreSlhdsa256fPublicKeyBytes);
    case KeyKind::kSlhDsaShake128s:
      return static_cast<usize>(abi::kPqcoreSlhdsa128sPublicKeyBytes);
    case KeyKind::kSlhDsaShake128f:
      return static_cast<usize>(abi::kPqcoreSlhdsa128fPublicKeyBytes);
    case KeyKind::kSlhDsaShake192s:
      return static_cast<usize>(abi::kPqcoreSlhdsa192sPublicKeyBytes);
    case KeyKind::kSlhDsaShake192f:
      return static_cast<usize>(abi::kPqcoreSlhdsa192fPublicKeyBytes);
    case KeyKind::kSlhDsaShake256s:
      return static_cast<usize>(abi::kPqcoreSlhdsa256sPublicKeyBytes);
    case KeyKind::kSlhDsaShake256f:
      return static_cast<usize>(abi::kPqcoreSlhdsa256fPublicKeyBytes);
    case KeyKind::kFnDsa512:
      return static_cast<usize>(abi::kPqcoreFndsa512PublicKeyBytes);
    case KeyKind::kFnDsa1024:
      return static_cast<usize>(abi::kPqcoreFndsa1024PublicKeyBytes);
    case KeyKind::kHqc128:
      return static_cast<usize>(abi::kPqcoreHqc128EncapsulationKeyBytes);
    case KeyKind::kHqc192:
      return static_cast<usize>(abi::kPqcoreHqc192EncapsulationKeyBytes);
    case KeyKind::kHqc256:
      return static_cast<usize>(abi::kPqcoreHqc256EncapsulationKeyBytes);
    case KeyKind::kSharedSecret:
    case KeyKind::kJournalMac:
    case KeyKind::kKek:
    case KeyKind::kAttestation:
      return 0U;
  }
  return 0U;
}

// Handle-indexed secret storage. `storage` is owned by the caller and is the
// only place secret bytes live; the vault keeps lengths, kinds and handles.
class KeyVault {
 public:
  // Three slots keep the storage inside the 16 KiB CSP region even when every
  // slot holds an ML-DSA-87 secret key (3 * 4896 = 14,688 bytes).
  static constexpr usize kSlots = 3U;
  static constexpr usize kMaxSecretBytes = 4896U;  // ML-DSA-87 secret key
  static constexpr usize kStorageBytes = kSlots * kMaxSecretBytes;
  static_assert(kStorageBytes <= pqfw::kCspRegionBytes,
                "key vault storage does not fit the CSP region");

  constexpr KeyVault(KeySlotTable& table, ByteSpan storage) noexcept
      : table_(table), storage_(storage), handles_{}, lengths_{}, kinds_{},
        used_{} {}

  KeyVault(const KeyVault&) = delete;
  KeyVault& operator=(const KeyVault&) = delete;
  KeyVault(KeyVault&&) = delete;
  KeyVault& operator=(KeyVault&&) = delete;
  ~KeyVault() = default;

  [[nodiscard]] Result<u32> store(KeyKind kind, ConstByteSpan secret) noexcept;
  [[nodiscard]] Result<ConstByteSpan> secret(u32 handle) const noexcept;
  [[nodiscard]] Result<KeyKind> kind(u32 handle) const noexcept;
  // Zeroizes the material, then retires and releases the table slot.
  [[nodiscard]] Result<void> release(u32 handle) noexcept;
  // Zeroizes every live slot (tamper/reset path).
  void zeroize_all() noexcept;
  // zeroize_all(), then wipes the whole storage area and the metadata. Called
  // at bring-up because .csp_ram is NOLOAD: it must never inherit bytes from a
  // previous boot.
  void scrub() noexcept;

  [[nodiscard]] usize live_slots() const noexcept;
  [[nodiscard]] bool storage_bound() const noexcept {
    return storage_.size() >= kStorageBytes;
  }

 private:
  [[nodiscard]] Result<usize> slot_of(u32 handle) const noexcept;
  [[nodiscard]] ByteSpan slot_bytes(usize slot) noexcept;

  KeySlotTable& table_;
  ByteSpan storage_;
  std::array<u32, kSlots> handles_;
  std::array<u32, kSlots> lengths_;
  std::array<KeyKind, kSlots> kinds_;
  std::array<bool, kSlots> used_;
};

class PqcoreKeyService final : public ICryptoBackend {
 public:
  // Largest public/encapsulation key of any bound algorithm (HQC-256 ek).
  static constexpr usize kMaxPublicKeyBytes =
      static_cast<usize>(abi::kPqcoreHqc256EncapsulationKeyBytes);

  constexpr PqcoreKeyService() noexcept
      : api_(nullptr), module_(0U), vault_(nullptr), entropy_class_(0U),
        entropy_bits_(0U), public_keys_{}, public_lengths_{}, public_handles_{},
        last_indicator_(0U), fault_latched_(false) {}

  PqcoreKeyService(const abi::PqcoreEngineApi& api, abi::PqcoreModule module,
                   KeyVault& vault) noexcept
      : PqcoreKeyService() {
    static_cast<void>(bind(api, module, vault));
  }

  PqcoreKeyService(const PqcoreKeyService&) = delete;
  PqcoreKeyService& operator=(const PqcoreKeyService&) = delete;
  PqcoreKeyService(PqcoreKeyService&&) = delete;
  PqcoreKeyService& operator=(PqcoreKeyService&&) = delete;
  ~PqcoreKeyService() = default;

  // Binds the engine, module and vault. The entropy values are the
  // integrator's attestation forwarded to the module before key generation.
  [[nodiscard]] Result<void> bind(
      const abi::PqcoreEngineApi& api, abi::PqcoreModule module, KeyVault& vault,
      u8 entropy_class = abi::kPqcoreEntropyClassOsCsprng,
      u16 entropy_bits = 256U) noexcept;

  [[nodiscard]] Result<void> execute(ServiceId id, ConstByteSpan in,
                                    ByteSpan out, u32& written) noexcept override;

  // Zeroizes the vault and drops every stored public key (reset path).
  void zeroize_all() noexcept;

  [[nodiscard]] u32 last_indicator() const noexcept { return last_indicator_; }
  [[nodiscard]] bool fault_latched() const noexcept { return fault_latched_; }

 private:
  struct MldsaParams {
    KeyKind kind;
    u32 public_key_bytes;
    u32 secret_key_bytes;
    u32 signature_bytes;
    decltype(&abi::pqcore_mldsa65_keygen) keygen;
    decltype(&abi::pqcore_mldsa65_sign) sign;
    decltype(&abi::pqcore_mldsa65_verify) verify;
  };

  struct MlkemParams {
    KeyKind kind;
    u32 encapsulation_key_bytes;
    u32 decapsulation_key_bytes;
    u32 ciphertext_bytes;
    decltype(&abi::pqcore_mlkem768_keygen) keygen;
    decltype(&abi::pqcore_mlkem768_encaps) encaps;
    decltype(&abi::pqcore_mlkem768_decaps) decaps;
  };

  struct SlhdsaParams {
    KeyKind kind;
    u32 public_key_bytes;
    u32 secret_key_bytes;
    u32 signature_bytes;
    decltype(&abi::pqcore_slhdsa128f_keygen) keygen;
    decltype(&abi::pqcore_slhdsa128f_sign) sign;
    decltype(&abi::pqcore_slhdsa128f_verify) verify;
  };

  struct FndsaParams {
    KeyKind kind;
    u32 public_key_bytes;
    u32 secret_key_bytes;
    u32 signature_bytes;
    decltype(&abi::pqcore_fndsa512_keygen) keygen;
    decltype(&abi::pqcore_fndsa512_sign) sign;
    decltype(&abi::pqcore_fndsa512_verify) verify;
  };

  struct HqcParams {
    KeyKind kind;
    u32 encapsulation_key_bytes;
    u32 decapsulation_key_bytes;
    u32 ciphertext_bytes;
    decltype(&abi::pqcore_hqc128_keygen) keygen;
    decltype(&abi::pqcore_hqc128_encaps) encaps;
    decltype(&abi::pqcore_hqc128_decaps) decaps;
  };

  [[nodiscard]] Result<void> declare_entropy() noexcept;
  [[nodiscard]] Error record_error(Error error) noexcept;
  [[nodiscard]] MldsaParams mldsa_params(KeyKind kind) const noexcept;
  [[nodiscard]] MlkemParams mlkem_params(KeyKind kind) const noexcept;
  [[nodiscard]] SlhdsaParams slhdsa_params(KeyKind kind) const noexcept;
  [[nodiscard]] FndsaParams fndsa_params(KeyKind kind) const noexcept;
  [[nodiscard]] HqcParams hqc_params(KeyKind kind) const noexcept;

  [[nodiscard]] Result<void> mldsa_keygen(KeyKind kind, ByteSpan out,
                                          u32& written) noexcept;
  [[nodiscard]] Result<void> mldsa_sign(KeyKind kind, ConstByteSpan in,
                                        ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> mldsa_verify(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> mlkem_keygen(KeyKind kind, ByteSpan out,
                                          u32& written) noexcept;
  [[nodiscard]] Result<void> mlkem_encaps(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> mlkem_decaps(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> slhdsa_keygen(KeyKind kind, ByteSpan out,
                                           u32& written) noexcept;
  [[nodiscard]] Result<void> slhdsa_sign(KeyKind kind, ConstByteSpan in,
                                         ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> slhdsa_verify(KeyKind kind, ConstByteSpan in,
                                           ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> slhdsa_hash_sign(ConstByteSpan in, ByteSpan out,
                                              u32& written) noexcept;
  [[nodiscard]] Result<void> slhdsa_hash_verify(ConstByteSpan in, ByteSpan out,
                                                u32& written) noexcept;
  [[nodiscard]] Result<void> fndsa_keygen(KeyKind kind, ByteSpan out,
                                          u32& written) noexcept;
  [[nodiscard]] Result<void> fndsa_sign(KeyKind kind, ConstByteSpan in,
                                        ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> fndsa_verify(KeyKind kind, ConstByteSpan in,
                                          ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> hqc_keygen(KeyKind kind, ByteSpan out,
                                        u32& written) noexcept;
  [[nodiscard]] Result<void> hqc_encaps(KeyKind kind, ConstByteSpan in,
                                        ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> hqc_decaps(KeyKind kind, ConstByteSpan in,
                                        ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> hash_digest(ServiceId id, ConstByteSpan in,
                                         ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> random_bytes(ConstByteSpan in, ByteSpan out,
                                          u32& written) noexcept;
  [[nodiscard]] Result<void> lms_verify(ConstByteSpan in, ByteSpan out,
                                        u32& written) noexcept;
  [[nodiscard]] Result<void> hss_verify(ConstByteSpan in, ByteSpan out,
                                        u32& written) noexcept;
  [[nodiscard]] Result<void> key_export_public(ConstByteSpan in, ByteSpan out,
                                               u32& written) noexcept;
  [[nodiscard]] Result<void> key_release(ConstByteSpan in, ByteSpan out,
                                         u32& written) noexcept;

  [[nodiscard]] Result<void> store_public_key(u32 handle, KeyKind kind,
                                              ConstByteSpan public_key) noexcept;
  [[nodiscard]] Result<ConstByteSpan> public_key(u32 handle) const noexcept;
  void release_public_key(u32 handle) noexcept;

  const abi::PqcoreEngineApi* api_;
  abi::PqcoreModule module_;
  KeyVault* vault_;
  u8 entropy_class_;
  u16 entropy_bits_;
  std::array<std::array<u8, kMaxPublicKeyBytes>, KeyVault::kSlots>
      public_keys_;
  std::array<u32, KeyVault::kSlots> public_lengths_;
  std::array<u32, KeyVault::kSlots> public_handles_;
  u32 last_indicator_;
  bool fault_latched_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_PQCORE_CRYPTO_BACKEND_HPP
