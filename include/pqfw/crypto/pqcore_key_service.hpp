#ifndef PQFW_CRYPTO_PQCORE_CRYPTO_BACKEND_HPP
#define PQFW_CRYPTO_PQCORE_CRYPTO_BACKEND_HPP

// PQCore-backed crypto service backend with typed key-slot handles.
//
// KeyVault owns the secret key material. It never hands out raw pointers: a
// caller gets a 32-bit handle that indexes a KeySlotTable entry and a bounded
// vault slot. The vault storage is a member, so its owner places the object
// (the firmware image places it in the CSP region; the linker reserves it).
//
// PqcoreKeyService routes ML-DSA-65 keygen/sign/verify through the engine
// table. Request/response layouts (little-endian lengths are the span sizes):
//   kMlDsa65Keygen  in: empty
//                   out: handle u32 || public key (1952 B)
//   kMlDsa65Sign    in: handle u32 || message
//                   out: signature (3309 B)
//   kMlDsa65Verify  in: public key (1952 B) || signature (3309 B) || message
//                   out: one status byte (0 verified)
// The secret key is written straight into the vault and the temporary buffer
// is zeroized before returning, on success and on every error path.
//
// ML-KEM-768 and ML-DSA-87 return kUnsupported until their secret-use policy
// (and a KEM shared-secret handoff) is designed; they are never approximated.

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

enum class KeyKind : u32 {
  kMlDsa65 = 1,
  kMlDsa87 = 2,
  kMlKem768 = 3,
  kJournalMac = 4,
  kKek = 5,
  kAttestation = 6,
};

class KeyVault {
 public:
  static constexpr usize kSlots = 4U;
  static constexpr usize kMaxSecretBytes = 4896U;  // ML-DSA-87 secret key bound

  explicit KeyVault(KeySlotTable& table) noexcept;

  KeyVault(const KeyVault&) = delete;
  KeyVault& operator=(const KeyVault&) = delete;
  KeyVault(KeyVault&&) = delete;
  KeyVault& operator=(KeyVault&&) = delete;
  ~KeyVault() = default;

  [[nodiscard]] Result<u32> store(KeyKind kind, ConstByteSpan secret) noexcept;
  [[nodiscard]] Result<ConstByteSpan> secret(u32 handle) const noexcept;
  // Zeroizes the material, then retires and releases the table slot.
  [[nodiscard]] Result<void> release(u32 handle) noexcept;
  // Zeroizes every live slot (tamper/reset path).
  void zeroize_all() noexcept;

  [[nodiscard]] usize live_slots() const noexcept;

 private:
  [[nodiscard]] Result<usize> slot_of(u32 handle) const noexcept;

  KeySlotTable& table_;
  std::array<std::array<u8, kMaxSecretBytes>, kSlots> secrets_;
  std::array<u32, kSlots> handles_;
  std::array<u32, kSlots> lengths_;
  std::array<KeyKind, kSlots> kinds_;
  std::array<bool, kSlots> used_;
};

class PqcoreKeyService final : public ICryptoBackend {
 public:
  PqcoreKeyService(const abi::PqcoreEngineApi& api,
                      abi::PqcoreModule module, KeyVault& vault) noexcept;

  PqcoreKeyService(const PqcoreKeyService&) = delete;
  PqcoreKeyService& operator=(const PqcoreKeyService&) = delete;
  PqcoreKeyService(PqcoreKeyService&&) = delete;
  PqcoreKeyService& operator=(PqcoreKeyService&&) = delete;
  ~PqcoreKeyService() = default;

  [[nodiscard]] Result<void> execute(ServiceId id, ConstByteSpan in,
                                    ByteSpan out, u32& written) noexcept override;

  [[nodiscard]] u32 last_indicator() const noexcept { return last_indicator_; }
  [[nodiscard]] bool fault_latched() const noexcept { return fault_latched_; }

 private:
  [[nodiscard]] Result<void> mldsa65_keygen(ByteSpan out, u32& written) noexcept;
  [[nodiscard]] Result<void> mldsa65_sign(ConstByteSpan in, ByteSpan out,
                                         u32& written) noexcept;
  [[nodiscard]] Result<void> mldsa65_verify(ConstByteSpan in, ByteSpan out,
                                           u32& written) noexcept;

  const abi::PqcoreEngineApi& api_;
  abi::PqcoreModule module_;
  KeyVault& vault_;
  u32 last_indicator_;
  bool fault_latched_;
};

}  // namespace crypto
}  // namespace pqfw

#endif  // PQFW_CRYPTO_PQCORE_CRYPTO_BACKEND_HPP
