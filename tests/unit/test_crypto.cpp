#include <array>

#include "pqfw/crypto/cast_runner.hpp"
#include "pqfw/crypto/crypto_service.hpp"
#include "pqfw/crypto/entropy_manager.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/crypto/pct_runner.hpp"
#include "pqfw/crypto/state_store_lms.hpp"
#include "sim_host/sim_entropy.hpp"
#include "sim_host/sim_nvm.hpp"
#include "test_support.hpp"

namespace {

pqfw::crypto::CastVector make_vector(pqfw::u8 seed, pqfw::usize length) {
  pqfw::crypto::CastVector vector{};
  vector.id = pqfw::crypto::ServiceId::kTestEcho;
  vector.input_length = length;
  vector.expected_length = length;
  for (pqfw::usize index = 0U; index < length; ++index) {
    vector.input[index] = static_cast<pqfw::u8>(seed + index);
    vector.expected[index] = static_cast<pqfw::u8>(seed + index);
  }
  return vector;
}

}  // namespace

void test_entropy_manager_boundary() {
  pqfw::bsp::SimEntropy source(0x99U);
  pqfw::crypto::EntropyManager manager(source);
  PQFW_CHECK(manager.is_ready());

  std::array<pqfw::u8, 8> bytes{};
  PQFW_CHECK(manager.fill(pqfw::ByteSpan(bytes.data(), bytes.size())).is_ok());
  PQFW_CHECK(manager.requests() == 1U);
  PQFW_CHECK(manager.health() == pqfw::hal::EntropyHealth::kReady);

  // Empty request is a no-op and is not counted.
  PQFW_CHECK(manager.fill(pqfw::ByteSpan()).is_ok());
  PQFW_CHECK(manager.requests() == 1U);

  // Oversized raw request is refused before reaching the driver.
  std::array<pqfw::u8, pqfw::crypto::EntropyManager::kMaxRequestBytes + 1U> too_big{};
  PQFW_CHECK(manager.fill(pqfw::ByteSpan(too_big.data(), too_big.size())).error() ==
             pqfw::Error::kOutOfRange);

  // Unhealthy source: refuse, never substitute.
  source.set_health(pqfw::hal::EntropyHealth::kContinuousTestFailed);
  PQFW_CHECK(!manager.is_ready());
  PQFW_CHECK(manager.fill(pqfw::ByteSpan(bytes.data(), bytes.size())).error() ==
             pqfw::Error::kEntropyFailure);
  PQFW_CHECK(manager.requests() == 1U);
  PQFW_CHECK(source.bytes_served() == 8U);

  manager.zeroize();
}

void test_lms_state_store_paths() {
  pqfw::bsp::SimNvm nvm;
  pqfw::crypto::LmsStateStore store(nvm, 64U);
  PQFW_CHECK(store.state() == pqfw::crypto::LmsStoreState::kUninitialized);
  PQFW_CHECK(store.commit().error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(store.burn().error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(store.initialize().is_ok());
  PQFW_CHECK(store.state() == pqfw::crypto::LmsStoreState::kIdle);
  PQFW_CHECK(store.committed_index() == 0U);
  PQFW_CHECK(store.is_consistent());

  // Reserve -> burn -> commit.
  PQFW_CHECK(store.reserve_next().is_ok());
  PQFW_CHECK(store.reserved_index() == 1U);
  PQFW_CHECK(store.reserve_next().error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(store.commit().error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(store.burn().is_ok());
  PQFW_CHECK(store.commit().is_ok());
  PQFW_CHECK(store.committed_index() == 1U);

  PQFW_CHECK(store.reserve_next().is_ok());
  PQFW_CHECK(store.burn().is_ok());
  PQFW_CHECK(store.commit().is_ok());
  PQFW_CHECK(store.committed_index() == 2U);

  // Persisted record survives a new instance.
  pqfw::crypto::LmsStateStore reloaded(nvm, 64U);
  PQFW_CHECK(reloaded.initialize().is_ok());
  PQFW_CHECK(reloaded.committed_index() == 2U);
  PQFW_CHECK(reloaded.state() == pqfw::crypto::LmsStoreState::kCommitted);

  // Abort retires the store permanently.
  PQFW_CHECK(store.reserve_next().is_ok());
  store.abort();
  PQFW_CHECK(store.is_retired());
  PQFW_CHECK(!store.is_consistent());

  // A torn record retires the store instead of resetting the index to zero.
  nvm.inject_torn_write(64U + 7U, 0x03U);
  pqfw::crypto::LmsStateStore torn(nvm, 64U);
  PQFW_CHECK(torn.initialize().error() == pqfw::Error::kIntegrityFailed);
  PQFW_CHECK(torn.is_retired());

  // A blank record is a fresh store.
  pqfw::bsp::SimNvm blank;
  pqfw::crypto::LmsStateStore fresh(blank, 0U);
  PQFW_CHECK(fresh.initialize().is_ok());
  PQFW_CHECK(fresh.state() == pqfw::crypto::LmsStoreState::kIdle);
  PQFW_CHECK(fresh.committed_index() == 0U);
}

void test_key_slot_table() {
  pqfw::crypto::KeySlotTable table;
  PQFW_CHECK(table.active_count() == 0U);
  PQFW_CHECK(table.lookup(0U).error() == pqfw::Error::kInvalidArgument);
  PQFW_CHECK(table.lookup(99U).error() == pqfw::Error::kOutOfRange);
  PQFW_CHECK(table.retire(0U).error() == pqfw::Error::kInvalidArgument);

  std::array<pqfw::u32, pqfw::crypto::KeySlotTable::kSlots> handles{};
  for (pqfw::u32 index = 0U; index < handles.size(); ++index) {
    const pqfw::Result<pqfw::u32> handle = table.allocate(0x100U + index);
    PQFW_CHECK(handle.is_ok());
    PQFW_CHECK(handle.value() == index + 1U);
    handles[index] = handle.value();
  }
  PQFW_CHECK(table.active_count() == handles.size());
  PQFW_CHECK(table.allocate(1U).error() == pqfw::Error::kOutOfRange);
  PQFW_CHECK(table.lookup(handles[0]).is_ok());
  PQFW_CHECK(table.lookup(handles[0]).value()->algorithm == 0x100U);

  PQFW_CHECK(table.retire(handles[0]).is_ok());
  PQFW_CHECK(table.lookup(handles[0]).error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(table.retire(handles[0]).error() == pqfw::Error::kInvalidState);
  // Active slots cannot be released.
  PQFW_CHECK(table.release(handles[1]).error() == pqfw::Error::kInvalidState);
  PQFW_CHECK(table.release(handles[0]).is_ok());
  PQFW_CHECK(table.active_count() == handles.size() - 1U);

  const pqfw::Result<pqfw::u32> reused = table.allocate(0x200U);
  PQFW_CHECK(reused.is_ok());
  PQFW_CHECK(reused.value() == handles[0]);
}

void test_cast_and_pct_runners() {
  pqfw::crypto::TestEchoBackend backend;
  pqfw::crypto::CryptoService service(backend);

  pqfw::crypto::CastVector vectors[2] = {make_vector(1U, 3U), make_vector(4U, 4U)};
  pqfw::crypto::CastRunner runner(service, vectors, 2U);
  PQFW_CHECK(runner.run_all().is_ok());
  PQFW_CHECK(runner.passed());
  PQFW_CHECK(runner.failures() == 0U);

  vectors[1].expected[0] ^= 0xFFU;
  pqfw::crypto::CastRunner failing(service, vectors, 2U);
  PQFW_CHECK(failing.run_all().is_ok());
  PQFW_CHECK(!failing.passed());
  PQFW_CHECK(failing.failures() == 1U);

  pqfw::crypto::StubCryptoBackend stub;
  pqfw::crypto::CryptoService stub_service(stub);
  pqfw::crypto::CastRunner unsupported(stub_service, vectors, 1U);
  PQFW_CHECK(unsupported.run_all().error() == pqfw::Error::kUnsupported);
  PQFW_CHECK(!unsupported.passed());

  // PCT over a deterministic service.
  pqfw::crypto::PctRunner pct(service);
  std::array<pqfw::u8, 64> scratch{};
  const std::array<pqfw::u8, 4> input{1U, 2U, 3U, 4U};
  PQFW_CHECK(pct
                 .run(pqfw::crypto::ServiceId::kTestEcho,
                      pqfw::ConstByteSpan(input.data(), input.size()),
                      pqfw::ByteSpan(scratch.data(), scratch.size()))
                 .is_ok());
  PQFW_CHECK(pct.passed());
  PQFW_CHECK(pct.runs() == 1U);

  // Randomized services are not covered by this scaffold.
  PQFW_CHECK(pct
                 .run(pqfw::crypto::ServiceId::kMlDsa65Keygen,
                      pqfw::ConstByteSpan(input.data(), input.size()),
                      pqfw::ByteSpan(scratch.data(), scratch.size()))
                 .error() == pqfw::Error::kUnsupported);

  // Scratch too small.
  PQFW_CHECK(pct
                 .run(pqfw::crypto::ServiceId::kTestEcho,
                      pqfw::ConstByteSpan(input.data(), input.size()),
                      pqfw::ByteSpan(scratch.data(), 4U))
                 .error() == pqfw::Error::kInvalidLength);
}
