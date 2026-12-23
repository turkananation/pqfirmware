// Key vault and PQCore-backed crypto service backend.
//
// The live ML-DSA end-to-end path needs the real PQCore engine; it is covered
// by test-pqcore when the linked PQCore tree provides working ML-DSA. This
// test covers the vault lifecycle and the fail-closed backend contract in
// every build.

#include <array>

#include "pqfw/crypto/crypto_service.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/crypto/pqcore_key_service.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Error;
using pqfw::Result;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::crypto::CryptoService;
using pqfw::crypto::KeyKind;
using pqfw::crypto::KeySlotTable;
using pqfw::crypto::KeyVault;
using pqfw::crypto::PqcoreKeyService;
using pqfw::crypto::ServiceId;

void test_key_vault_lifecycle() {
  KeySlotTable table;
  std::array<u8, KeyVault::kStorageBytes> storage{};
  KeyVault vault(table, ByteSpan(storage.data(), storage.size()));
  PQFW_CHECK(vault.storage_bound());
  std::array<u8, 64> secret{};
  for (usize index = 0U; index < secret.size(); ++index) {
    secret[index] = static_cast<u8>(0xC0U + index);
  }

  const Result<u32> handle =
      vault.store(KeyKind::kMlDsa65, ConstByteSpan(secret.data(), secret.size()));
  PQFW_CHECK(handle.is_ok());
  PQFW_CHECK(vault.live_slots() == 1U);
  PQFW_CHECK(table.active_count() == 1U);

  // A stored key is readable through its typed handle only.
  const Result<ConstByteSpan> stored = vault.secret(handle.value());
  PQFW_CHECK(stored.is_ok() && stored.value().size() == secret.size());
  PQFW_CHECK(stored.is_ok() && stored.value()[0] == secret[0]);
  PQFW_CHECK(vault.kind(handle.value()).value() == KeyKind::kMlDsa65);
  PQFW_CHECK(vault.secret(handle.value() + 1U).error() == Error::kNotFound);
  PQFW_CHECK(vault.secret(0U).error() == Error::kInvalidArgument);

  // Empty and oversized secrets are refused before a slot is consumed.
  PQFW_CHECK(vault.store(KeyKind::kMlDsa65, ConstByteSpan()).error() ==
             Error::kInvalidLength);
  std::array<u8, KeyVault::kMaxSecretBytes + 1U> oversized{};
  PQFW_CHECK(vault
                 .store(KeyKind::kMlDsa65,
                        ConstByteSpan(oversized.data(), oversized.size()))
                 .error() == Error::kInvalidLength);

  // Release zeroizes and retires the slot; the handle is dead afterwards.
  PQFW_CHECK(vault.release(handle.value()).is_ok());
  PQFW_CHECK(vault.live_slots() == 0U);
  PQFW_CHECK(vault.secret(handle.value()).error() == Error::kNotFound);
  PQFW_CHECK(vault.release(handle.value()).error() == Error::kNotFound);

  // Fill every vault slot, then zeroize all of them.
  std::array<u32, KeyVault::kSlots> handles{};
  for (usize slot = 0U; slot < handles.size(); ++slot) {
    const Result<u32> next =
        vault.store(KeyKind::kMlKem768,
                    ConstByteSpan(secret.data(), secret.size()));
    PQFW_CHECK(next.is_ok());
    handles[slot] = next.is_ok() ? next.value() : 0U;
  }
  PQFW_CHECK(vault.live_slots() == KeyVault::kSlots);
  PQFW_CHECK(vault
                 .store(KeyKind::kMlDsa87,
                        ConstByteSpan(secret.data(), secret.size()))
                 .error() == Error::kOutOfRange);
  vault.zeroize_all();
  PQFW_CHECK(vault.live_slots() == 0U);
  PQFW_CHECK(table.active_count() == 0U);
  for (usize slot = 0U; slot < handles.size(); ++slot) {
    PQFW_CHECK(vault.secret(handles[slot]).error() == Error::kNotFound);
  }

  // Undersized secret storage is refused rather than overrun.
  std::array<u8, 16> tiny{};
  KeyVault unbound(table, ByteSpan(tiny.data(), tiny.size()));
  PQFW_CHECK(!unbound.storage_bound());
  PQFW_CHECK(unbound
                 .store(KeyKind::kMlDsa65,
                        ConstByteSpan(secret.data(), secret.size()))
                 .error() == Error::kOutOfRange);
}

void test_pqcore_backend_fail_closed() {
  KeySlotTable table;
  std::array<u8, KeyVault::kStorageBytes> storage{};
  KeyVault vault(table, ByteSpan(storage.data(), storage.size()));
  const pqfw::abi::PqcoreEngineApi null_engine{};
  PqcoreKeyService backend(null_engine, 0U, vault);
  CryptoService service(backend);

  std::array<u8, 4096> out{};
  PQFW_CHECK(service
                 .execute(ServiceId::kMlDsa65Keygen, ConstByteSpan(),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kNotInitialized);
  std::array<u8, 4> handle{1U, 0U, 0U, 0U};
  PQFW_CHECK(service
                 .execute(ServiceId::kMlDsa65Sign,
                          ConstByteSpan(handle.data(), handle.size()),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kNotInitialized);
  PQFW_CHECK(service
                 .execute(ServiceId::kMlDsa65Verify,
                          ConstByteSpan(handle.data(), handle.size()),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kNotInitialized);
  PQFW_CHECK(service
                 .execute(ServiceId::kMlKem768Keygen, ConstByteSpan(),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kNotInitialized);
  PQFW_CHECK(service
                 .execute(ServiceId::kMlDsa87Keygen, ConstByteSpan(),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kNotInitialized);
  // LMS signing is deferred by the HSS P0 rule and the C ABI has no signer.
  PQFW_CHECK(service
                 .execute(ServiceId::kLmsSign, ConstByteSpan(),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kUnsupported);
  PQFW_CHECK(service
                 .execute(ServiceId::kKeyExportPublic,
                          ConstByteSpan(handle.data(), handle.size()),
                          ByteSpan(out.data(), out.size()))
                 .error() == Error::kNotFound);
}

}  // namespace

void test_crypto_backend_and_vault() {
  test_key_vault_lifecycle();
  test_pqcore_backend_fail_closed();
}
