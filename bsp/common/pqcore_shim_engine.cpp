#include "common/pqcore_shim_engine.hpp"

#if defined(PQFW_HAVE_PQCORE_SHIM)

namespace pqfw {
namespace bsp {

bool shim_engine_available() noexcept { return true; }

const abi::PqcoreEngineApi& shim_engine_api() noexcept {
  static const abi::PqcoreEngineApi table = [] {
    abi::PqcoreEngineApi api{};
    // Lifecycle, hashing, DRBG and module services.
    api.abi_version = &abi::pqcore_abi_version;
    api.module_create = &abi::pqcore_module_create;
    api.module_destroy = &abi::pqcore_module_destroy;
    api.module_state = &abi::pqcore_module_state;
    api.module_integrity_check = &abi::pqcore_module_integrity_check;
    api.module_self_test = &abi::pqcore_module_self_test;
    api.module_instantiate_drbg = &abi::pqcore_module_instantiate_drbg;
    api.module_declare_entropy_source = &abi::pqcore_module_declare_entropy_source;
    api.module_finalize = &abi::pqcore_module_finalize;
    api.module_sha256 = &abi::pqcore_module_sha256;
    api.module_sha3_256 = &abi::pqcore_module_sha3_256;
    api.module_random_bytes = &abi::pqcore_module_random_bytes;
    api.module_zeroize = &abi::pqcore_module_zeroize;
    api.module_last_error = &abi::pqcore_module_last_error;
    // ML-DSA 44/65/87.
    api.mldsa44_keygen = &abi::pqcore_mldsa44_keygen;
    api.mldsa44_sign = &abi::pqcore_mldsa44_sign;
    api.mldsa44_verify = &abi::pqcore_mldsa44_verify;
    api.mldsa65_keygen = &abi::pqcore_mldsa65_keygen;
    api.mldsa65_sign = &abi::pqcore_mldsa65_sign;
    api.mldsa65_verify = &abi::pqcore_mldsa65_verify;
    api.mldsa87_keygen = &abi::pqcore_mldsa87_keygen;
    api.mldsa87_sign = &abi::pqcore_mldsa87_sign;
    api.mldsa87_verify = &abi::pqcore_mldsa87_verify;
    // ML-KEM 512/768/1024.
    api.mlkem512_keygen = &abi::pqcore_mlkem512_keygen;
    api.mlkem512_encaps = &abi::pqcore_mlkem512_encaps;
    api.mlkem512_decaps = &abi::pqcore_mlkem512_decaps;
    api.mlkem768_keygen = &abi::pqcore_mlkem768_keygen;
    api.mlkem768_encaps = &abi::pqcore_mlkem768_encaps;
    api.mlkem768_decaps = &abi::pqcore_mlkem768_decaps;
    api.mlkem1024_keygen = &abi::pqcore_mlkem1024_keygen;
    api.mlkem1024_encaps = &abi::pqcore_mlkem1024_encaps;
    api.mlkem1024_decaps = &abi::pqcore_mlkem1024_decaps;
    // SLH-DSA-SHA2-128f.
    api.slhdsa128f_keygen = &abi::pqcore_slhdsa128f_keygen;
    api.slhdsa128f_sign = &abi::pqcore_slhdsa128f_sign;
    api.slhdsa128f_verify = &abi::pqcore_slhdsa128f_verify;
    // Hash-based verification.
    api.lms_verify = &abi::pqcore_lms_verify;
    api.hss_verify = &abi::pqcore_hss_verify;
    api.hss_public_key_levels = &abi::pqcore_hss_public_key_levels;
    return api;
  }();
  return table;
}

}  // namespace bsp
}  // namespace pqfw

#else  // !PQFW_HAVE_PQCORE_SHIM

namespace pqfw {
namespace bsp {

bool shim_engine_available() noexcept { return false; }

const abi::PqcoreEngineApi& shim_engine_api() noexcept {
  static const abi::PqcoreEngineApi table{};
  return table;
}

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_HAVE_PQCORE_SHIM
