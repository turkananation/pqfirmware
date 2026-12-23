// Entropy/DRBG tests: source declaration, reseed policy and fail-closed
// latching, plus the deterministic qemu RV32 test source.

#include <array>

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/crypto/drbg_manager.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"
#include "sim_host/sim_entropy.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::Error;
using pqfw::u16;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::abi::PqcoreEngineApi;
using pqfw::abi::PqcoreError;
using pqfw::abi::PqcoreModule;
using pqfw::abi::PqcoreServiceOutput;

struct FakeDrbgEngine {
  static inline u32 instantiate_calls = 0U;
  static inline u32 declare_calls = 0U;
  static inline u32 random_calls = 0U;
  static inline u32 last_seed_len = 0U;
  static inline u8 last_class = 0xFFU;
  static inline u16 last_bits = 0U;
  static inline bool fail_instantiate = false;
  static inline bool fail_random = false;

  static void reset() {
    instantiate_calls = 0U;
    declare_calls = 0U;
    random_calls = 0U;
    last_seed_len = 0U;
    last_class = 0xFFU;
    last_bits = 0U;
    fail_instantiate = false;
    fail_random = false;
  }

  static PqcoreError instantiate(PqcoreModule module, const u8* seed,
                                 u32 len) noexcept {
    static_cast<void>(module);
    static_cast<void>(seed);
    ++instantiate_calls;
    last_seed_len = len;
    return fail_instantiate ? PqcoreError{pqfw::abi::kPqcoreEntropyFailure, 1U}
                            : PqcoreError{pqfw::abi::kPqcoreOk, 0U};
  }

  static PqcoreError declare(PqcoreModule module, u8 source_class,
                             u16 assessed_bits) noexcept {
    static_cast<void>(module);
    ++declare_calls;
    last_class = source_class;
    last_bits = assessed_bits;
    return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
  }

  static PqcoreError random(PqcoreModule module, u8* out, u32 len,
                            PqcoreServiceOutput* service) noexcept {
    static_cast<void>(module);
    if (service != nullptr) {
      service->indicator = 1U;
      service->written = len;
    }
    ++random_calls;
    if (fail_random) {
      return PqcoreError{pqfw::abi::kPqcoreInternal, 2U};
    }
    for (u32 index = 0U; index < len; ++index) {
      out[index] = static_cast<u8>(index ^ 0x5AU);
    }
    return PqcoreError{pqfw::abi::kPqcoreOk, 0U};
  }

  static PqcoreEngineApi api() {
    PqcoreEngineApi table{};
    table.module_instantiate_drbg = &instantiate;
    table.module_declare_entropy_source = &declare;
    table.module_random_bytes = &random;
    return table;
  }
};

// Reports healthy while failing every read: the manager must not trust the
// health flag alone.
class FailingSource final : public pqfw::hal::IEntropy {
 public:
  [[nodiscard]] pqfw::Result<void> get_bytes(ByteSpan out) noexcept override {
    static_cast<void>(out);
    return Error::kEntropyFailure;
  }
  [[nodiscard]] pqfw::hal::EntropyHealth health() const noexcept override {
    return pqfw::hal::EntropyHealth::kReady;
  }
  [[nodiscard]] u8 min_entropy_bits_per_byte() const noexcept override {
    return 8U;
  }
  void zeroize() noexcept override { ++zeroize_calls; }
  u32 zeroize_calls = 0U;
};

constexpr pqfw::crypto::EntropySourceDeclaration kDeclaration{
    pqfw::abi::kPqcoreEntropyClassHardwareTrng, 256U};

}  // namespace

void test_drbg_fail_closed() {
  FakeDrbgEngine::reset();
  const PqcoreEngineApi api = FakeDrbgEngine::api();

  // Unhealthy source: no seed is drawn, the manager latches.
  {
    pqfw::bsp::SimEntropy source;
    source.set_health(pqfw::hal::EntropyHealth::kContinuousTestFailed);
    pqfw::crypto::DrbgManager drbg(source, api, 0U, kDeclaration);
    PQFW_CHECK(drbg.initialize().error() == Error::kEntropyFailure);
    PQFW_CHECK(drbg.is_latched());
    PQFW_CHECK(FakeDrbgEngine::instantiate_calls == 0U);
    std::array<u8, 8U> out{};
    PQFW_CHECK(drbg.generate(ByteSpan(out.data(), out.size())).error() ==
               Error::kFaultLatched);
    PQFW_CHECK(drbg.request_reseed().error() == Error::kFaultLatched);
  }

  // Missing engine entry points: fail closed, no partial use.
  {
    pqfw::bsp::SimEntropy source;
    const PqcoreEngineApi empty{};
    pqfw::crypto::DrbgManager drbg(source, empty, 0U, kDeclaration);
    PQFW_CHECK(drbg.initialize().error() == Error::kNotInitialized);
    PQFW_CHECK(drbg.is_latched());
  }

  // A source that lies about health still fails on the read.
  {
    FailingSource source;
    pqfw::crypto::DrbgManager drbg(source, api, 0U, kDeclaration);
    PQFW_CHECK(drbg.initialize().error() == Error::kEntropyFailure);
    PQFW_CHECK(drbg.is_latched());
    PQFW_CHECK(source.zeroize_calls == 1U);
  }

  // A module instantiate failure latches, never retries in place.
  {
    FakeDrbgEngine::reset();
    FakeDrbgEngine::fail_instantiate = true;
    pqfw::bsp::SimEntropy source;
    pqfw::crypto::DrbgManager drbg(source, api, 0U, kDeclaration);
    PQFW_CHECK(drbg.initialize().error() == Error::kEntropyFailure);
    PQFW_CHECK(drbg.is_latched());
    FakeDrbgEngine::fail_instantiate = false;
  }

  // A random-bytes failure latches too.
  {
    FakeDrbgEngine::reset();
    pqfw::bsp::SimEntropy source;
    pqfw::crypto::DrbgManager drbg(source, api, 0U, kDeclaration);
    PQFW_CHECK(drbg.initialize().is_ok());
    FakeDrbgEngine::fail_random = true;
    std::array<u8, 16U> out{};
    PQFW_CHECK(drbg.generate(ByteSpan(out.data(), out.size())).error() ==
               Error::kEntropyFailure);
    PQFW_CHECK(drbg.is_latched());
    FakeDrbgEngine::fail_random = false;
  }
}

void test_drbg_reseed_policy() {
  FakeDrbgEngine::reset();
  const PqcoreEngineApi api = FakeDrbgEngine::api();
  pqfw::bsp::SimEntropy source;
  pqfw::crypto::DrbgManager drbg(source, api, 0U, kDeclaration);

  PQFW_CHECK(drbg.generate(ByteSpan()).error() == Error::kNotInitialized);
  PQFW_CHECK(drbg.initialize().is_ok());
  PQFW_CHECK(!drbg.is_latched());
  PQFW_CHECK(FakeDrbgEngine::declare_calls == 1U);
  PQFW_CHECK(FakeDrbgEngine::last_class == kDeclaration.source_class);
  PQFW_CHECK(FakeDrbgEngine::last_bits == kDeclaration.assessed_min_entropy_bits);
  PQFW_CHECK(FakeDrbgEngine::instantiate_calls == 1U);
  PQFW_CHECK(FakeDrbgEngine::last_seed_len ==
             pqfw::crypto::DrbgManager::kSeedBytes);

  std::array<u8, 32U> out{};
  PQFW_CHECK(drbg.generate(ByteSpan(out.data(), out.size())).is_ok());
  PQFW_CHECK(FakeDrbgEngine::random_calls == 1U);
  PQFW_CHECK(drbg.since_reseed() == 1U);

  PQFW_CHECK(drbg.request_reseed().is_ok());
  PQFW_CHECK(drbg.generate(ByteSpan(out.data(), out.size())).is_ok());
  PQFW_CHECK(drbg.reseeds() == 2U);
  PQFW_CHECK(drbg.since_reseed() == 1U);

  // The window is enforced before the next draw: the 64th draw in the loop
  // starts from since_reseed == 64 and reseeds first.
  for (u32 index = 0U; index < pqfw::crypto::DrbgManager::kReseedInterval;
       ++index) {
    PQFW_CHECK(drbg.generate(ByteSpan(out.data(), out.size())).is_ok());
  }
  PQFW_CHECK(drbg.reseeds() == 3U);
  PQFW_CHECK(drbg.since_reseed() == 1U);
  PQFW_CHECK(drbg.generate(ByteSpan(out.data(), out.size())).is_ok());
  PQFW_CHECK(drbg.reseeds() == 3U);
  PQFW_CHECK(drbg.generated_calls() ==
             2U + pqfw::crypto::DrbgManager::kReseedInterval + 1U);
}

void test_qemu_test_entropy_source() {
  pqfw::bsp::QemuTestEntropy first(0x1234U);
  pqfw::bsp::QemuTestEntropy second(0x1234U);
  std::array<u8, 16U> a{};
  std::array<u8, 16U> b{};
  PQFW_CHECK(first.get_bytes(ByteSpan(a.data(), a.size())).is_ok());
  PQFW_CHECK(second.get_bytes(ByteSpan(b.data(), b.size())).is_ok());
  PQFW_CHECK(a == b);  // deterministic by seed
  PQFW_CHECK(first.bytes_served() == a.size());
  PQFW_CHECK(first.min_entropy_bits_per_byte() == 8U);
  PQFW_CHECK(first.health() == pqfw::hal::EntropyHealth::kReady);

  // It is a test source: unhealthy refuses, it never synthesizes output.
  first.set_health(pqfw::hal::EntropyHealth::kStalled);
  PQFW_CHECK(first.get_bytes(ByteSpan(a.data(), a.size())).error() ==
             Error::kEntropyFailure);

  // Zeroize resets the stream to a fixed state.
  pqfw::bsp::QemuTestEntropy third(0x1234U);
  third.zeroize();
  std::array<u8, 4U> c{};
  PQFW_CHECK(third.get_bytes(ByteSpan(c.data(), c.size())).is_ok());
  pqfw::bsp::QemuTestEntropy fourth(1U);
  std::array<u8, 4U> d{};
  PQFW_CHECK(fourth.get_bytes(ByteSpan(d.data(), d.size())).is_ok());
  PQFW_CHECK(c == d);
}
