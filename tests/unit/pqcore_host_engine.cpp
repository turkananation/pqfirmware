#include "pqcore_host_engine.hpp"

#if defined(PQFW_HAVE_PQCORE)

namespace pqfw {
namespace test {

namespace {

// SHA-256 of the empty string: the integrity check hashes a zero-length
// caller image.
constexpr u8 kEmptyImageSha256[32] = {
    0xE3U, 0xB0U, 0xC4U, 0x42U, 0x98U, 0xFCU, 0x1CU, 0x14U, 0x9AU, 0xFBU, 0xF4U,
    0xC8U, 0x99U, 0x6FU, 0xB9U, 0x24U, 0x27U, 0xAEU, 0x41U, 0xE4U, 0x64U, 0x9BU,
    0x93U, 0x4CU, 0xA4U, 0x95U, 0x99U, 0x1BU, 0x78U, 0x52U, 0xB8U, 0x55U};

abi::PqcoreModule g_module = 0U;
bool g_initialized = false;
bool g_attempted = false;

const abi::PqcoreEngineApi& engine_api() {
  static const abi::PqcoreEngineApi api = [] {
    abi::PqcoreEngineApi table{};
    table.abi_version = &abi::pqcore_abi_version;
    table.module_create = &abi::pqcore_module_create;
    table.module_destroy = &abi::pqcore_module_destroy;
    table.module_state = &abi::pqcore_module_state;
    table.module_integrity_check = &abi::pqcore_module_integrity_check;
    table.module_integrity_check_embedded = &abi::pqcore_module_integrity_check_embedded;
    table.module_self_test = &abi::pqcore_module_self_test;
    table.module_instantiate_drbg = &abi::pqcore_module_instantiate_drbg;
    table.module_finalize = &abi::pqcore_module_finalize;
    table.module_declare_entropy_source = &abi::pqcore_module_declare_entropy_source;
    table.module_sha256 = &abi::pqcore_module_sha256;
    table.module_sha3_256 = &abi::pqcore_module_sha3_256;
    table.module_shake128 = &abi::pqcore_module_shake128;
    table.module_shake256 = &abi::pqcore_module_shake256;
    table.module_keccak_permute = &abi::pqcore_module_keccak_permute;
    table.module_set_entropy_callback = &abi::pqcore_module_set_entropy_callback;
    table.module_random_bytes = &abi::pqcore_module_random_bytes;
    table.module_reseed = &abi::pqcore_module_reseed;
    table.module_zeroize = &abi::pqcore_module_zeroize;
    table.module_last_error = &abi::pqcore_module_last_error;
    table.fndsa512_keygen = &abi::pqcore_fndsa512_keygen;
    table.fndsa512_sign = &abi::pqcore_fndsa512_sign;
    table.fndsa512_verify = &abi::pqcore_fndsa512_verify;
    table.fndsa1024_keygen = &abi::pqcore_fndsa1024_keygen;
    table.fndsa1024_sign = &abi::pqcore_fndsa1024_sign;
    table.fndsa1024_verify = &abi::pqcore_fndsa1024_verify;
    table.hqc128_keygen = &abi::pqcore_hqc128_keygen;
    table.hqc128_encaps = &abi::pqcore_hqc128_encaps;
    table.hqc128_decaps = &abi::pqcore_hqc128_decaps;
    table.hqc192_keygen = &abi::pqcore_hqc192_keygen;
    table.hqc192_encaps = &abi::pqcore_hqc192_encaps;
    table.hqc192_decaps = &abi::pqcore_hqc192_decaps;
    table.hqc256_keygen = &abi::pqcore_hqc256_keygen;
    table.hqc256_encaps = &abi::pqcore_hqc256_encaps;
    table.hqc256_decaps = &abi::pqcore_hqc256_decaps;
    table.lms_verify = &abi::pqcore_lms_verify;
    table.hss_verify = &abi::pqcore_hss_verify;
    table.hss_public_key_levels = &abi::pqcore_hss_public_key_levels;
    table.mldsa44_keygen = &abi::pqcore_mldsa44_keygen;
    table.mldsa44_sign = &abi::pqcore_mldsa44_sign;
    table.mldsa44_verify = &abi::pqcore_mldsa44_verify;
    table.mldsa65_keygen = &abi::pqcore_mldsa65_keygen;
    table.mldsa65_sign = &abi::pqcore_mldsa65_sign;
    table.mldsa65_verify = &abi::pqcore_mldsa65_verify;
    table.mldsa87_keygen = &abi::pqcore_mldsa87_keygen;
    table.mldsa87_sign = &abi::pqcore_mldsa87_sign;
    table.mldsa87_verify = &abi::pqcore_mldsa87_verify;
    table.mlkem512_keygen = &abi::pqcore_mlkem512_keygen;
    table.mlkem512_encaps = &abi::pqcore_mlkem512_encaps;
    table.mlkem512_decaps = &abi::pqcore_mlkem512_decaps;
    table.mlkem768_keygen = &abi::pqcore_mlkem768_keygen;
    table.mlkem768_encaps = &abi::pqcore_mlkem768_encaps;
    table.mlkem768_decaps = &abi::pqcore_mlkem768_decaps;
    table.mlkem1024_keygen = &abi::pqcore_mlkem1024_keygen;
    table.mlkem1024_encaps = &abi::pqcore_mlkem1024_encaps;
    table.mlkem1024_decaps = &abi::pqcore_mlkem1024_decaps;
    table.mlkem512_export_public = &abi::pqcore_mlkem512_export_public;
    table.mlkem768_export_public = &abi::pqcore_mlkem768_export_public;
    table.mlkem1024_export_public = &abi::pqcore_mlkem1024_export_public;
    table.slhdsa128s_keygen = &abi::pqcore_slhdsa128s_keygen;
    table.slhdsa128s_sign = &abi::pqcore_slhdsa128s_sign;
    table.slhdsa128s_verify = &abi::pqcore_slhdsa128s_verify;
    table.slhdsa128f_keygen = &abi::pqcore_slhdsa128f_keygen;
    table.slhdsa128f_sign = &abi::pqcore_slhdsa128f_sign;
    table.slhdsa128f_verify = &abi::pqcore_slhdsa128f_verify;
    table.slhdsa192s_keygen = &abi::pqcore_slhdsa192s_keygen;
    table.slhdsa192s_sign = &abi::pqcore_slhdsa192s_sign;
    table.slhdsa192s_verify = &abi::pqcore_slhdsa192s_verify;
    table.slhdsa192f_keygen = &abi::pqcore_slhdsa192f_keygen;
    table.slhdsa192f_sign = &abi::pqcore_slhdsa192f_sign;
    table.slhdsa192f_verify = &abi::pqcore_slhdsa192f_verify;
    table.slhdsa256s_keygen = &abi::pqcore_slhdsa256s_keygen;
    table.slhdsa256s_sign = &abi::pqcore_slhdsa256s_sign;
    table.slhdsa256s_verify = &abi::pqcore_slhdsa256s_verify;
    table.slhdsa256f_keygen = &abi::pqcore_slhdsa256f_keygen;
    table.slhdsa256f_sign = &abi::pqcore_slhdsa256f_sign;
    table.slhdsa256f_verify = &abi::pqcore_slhdsa256f_verify;
    table.slhdsa_shake128s_keygen = &abi::pqcore_slhdsa_shake128s_keygen;
    table.slhdsa_shake128s_sign = &abi::pqcore_slhdsa_shake128s_sign;
    table.slhdsa_shake128s_verify = &abi::pqcore_slhdsa_shake128s_verify;
    table.slhdsa_shake128f_keygen = &abi::pqcore_slhdsa_shake128f_keygen;
    table.slhdsa_shake128f_sign = &abi::pqcore_slhdsa_shake128f_sign;
    table.slhdsa_shake128f_verify = &abi::pqcore_slhdsa_shake128f_verify;
    table.slhdsa_shake192s_keygen = &abi::pqcore_slhdsa_shake192s_keygen;
    table.slhdsa_shake192s_sign = &abi::pqcore_slhdsa_shake192s_sign;
    table.slhdsa_shake192s_verify = &abi::pqcore_slhdsa_shake192s_verify;
    table.slhdsa_shake192f_keygen = &abi::pqcore_slhdsa_shake192f_keygen;
    table.slhdsa_shake192f_sign = &abi::pqcore_slhdsa_shake192f_sign;
    table.slhdsa_shake192f_verify = &abi::pqcore_slhdsa_shake192f_verify;
    table.slhdsa_shake256s_keygen = &abi::pqcore_slhdsa_shake256s_keygen;
    table.slhdsa_shake256s_sign = &abi::pqcore_slhdsa_shake256s_sign;
    table.slhdsa_shake256s_verify = &abi::pqcore_slhdsa_shake256s_verify;
    table.slhdsa_shake256f_keygen = &abi::pqcore_slhdsa_shake256f_keygen;
    table.slhdsa_shake256f_sign = &abi::pqcore_slhdsa_shake256f_sign;
    table.slhdsa_shake256f_verify = &abi::pqcore_slhdsa_shake256f_verify;
    table.slhdsa128f_hash_sign = &abi::pqcore_slhdsa128f_hash_sign;
    table.slhdsa128f_hash_verify = &abi::pqcore_slhdsa128f_hash_verify;
    return table;
  }();
  return api;
}


Result<void> bring_up_operational_module() noexcept {
  const abi::PqcoreEngineApi& api = engine_api();
  abi::PqcoreModule module = 0U;
  abi::PqcoreError error = api.module_create(&module);
  if (error.code != abi::kPqcoreOk) {
    return Error::kInternal;
  }
  const u8 empty = 0U;
  error = api.module_integrity_check(module, &empty, 0U, kEmptyImageSha256);
  if (error.code != abi::kPqcoreOk) {
    (void)api.module_destroy(module);
    return Error::kIntegrityFailed;
  }
  error = api.module_self_test(module);
  if (error.code != abi::kPqcoreOk) {
    (void)api.module_destroy(module);
    return Error::kSelfTestFailed;
  }
  u8 seed[48] = {};
  for (usize index = 0U; index < sizeof(seed); ++index) {
    seed[index] = static_cast<u8>(index);
  }
  error = api.module_instantiate_drbg(module, seed, static_cast<u32>(sizeof(seed)));
  if (error.code != abi::kPqcoreOk) {
    (void)api.module_destroy(module);
    return Error::kEntropyFailure;
  }
  // The host test runs on a real OS CSPRNG. pqcore refuses a TestMock
  // declaration for key generation unless pqcore itself is built with its
  // internal `test-entropy` feature, which `pqcore-ffi` does not forward;
  // pqcore's own C ABI tests declare OS_CSPRNG for the same reason.
  error = api.module_declare_entropy_source(
      module, abi::kPqcoreEntropyClassOsCsprng, 256U);
  if (error.code != abi::kPqcoreOk) {
    (void)api.module_destroy(module);
    return Error::kEntropyFailure;
  }
  error = api.module_finalize(module);
  if (error.code != abi::kPqcoreOk) {
    (void)api.module_destroy(module);
    return Error::kInvalidState;
  }
  g_module = module;
  g_initialized = true;
  return {};
}

}  // namespace

bool host_engine_available() noexcept { return true; }

Result<void> host_engine_init() noexcept {
  if (g_initialized) {
    return {};
  }
  if (g_attempted) {
    return Error::kInvalidState;
  }
  g_attempted = true;
  return bring_up_operational_module();
}

void host_engine_shutdown() noexcept {
  if (!g_initialized) {
    return;
  }
  (void)engine_api().module_destroy(g_module);
  g_module = 0U;
  g_initialized = false;
}

const abi::PqcoreEngineApi* host_engine_api() noexcept { return &engine_api(); }

abi::PqcoreModule host_engine_module() noexcept { return g_module; }

Result<abi::PqcoreModule> host_engine_create_self_test_module() noexcept {
  const abi::PqcoreEngineApi& api = engine_api();
  abi::PqcoreModule module = 0U;
  const abi::PqcoreError create = api.module_create(&module);
  if (create.code != abi::kPqcoreOk) {
    return Error::kInternal;
  }
  const u8 empty = 0U;
  const abi::PqcoreError integrity =
      api.module_integrity_check(module, &empty, 0U, kEmptyImageSha256);
  if (integrity.code != abi::kPqcoreOk) {
    (void)api.module_destroy(module);
    return Error::kIntegrityFailed;
  }
  return module;
}

Result<void> host_engine_destroy_module(abi::PqcoreModule module) noexcept {
  const abi::PqcoreError error = engine_api().module_destroy(module);
  return (error.code == abi::kPqcoreOk) ? Result<void>{}
                                        : Result<void>{Error::kInternal};
}

}  // namespace test
}  // namespace pqfw

#else

namespace pqfw {
namespace test {

bool host_engine_available() noexcept { return false; }

Result<void> host_engine_init() noexcept { return Error::kNotInitialized; }

void host_engine_shutdown() noexcept {}

const abi::PqcoreEngineApi* host_engine_api() noexcept { return nullptr; }

abi::PqcoreModule host_engine_module() noexcept { return 0U; }

Result<abi::PqcoreModule> host_engine_create_self_test_module() noexcept {
  return Error::kNotInitialized;
}

Result<void> host_engine_destroy_module(abi::PqcoreModule /*module*/) noexcept {
  return Error::kNotInitialized;
}

}  // namespace test
}  // namespace pqfw

#endif
