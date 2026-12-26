#include "common/pqcore_shim_engine.hpp"

#if defined(PQFW_HAVE_PQCORE_SHIM)

namespace pqfw {
namespace bsp {

bool shim_engine_available() noexcept { return true; }

const abi::PqcoreEngineApi& shim_engine_api() noexcept {
  static const abi::PqcoreEngineApi table = [] {
    abi::PqcoreEngineApi api{};
    api.abi_version = &abi::pqcore_abi_version;
    api.module_create = &abi::pqcore_module_create;
    api.module_destroy = &abi::pqcore_module_destroy;
    api.module_state = &abi::pqcore_module_state;
    api.module_integrity_check = &abi::pqcore_module_integrity_check;
    api.module_integrity_check_embedded = &abi::pqcore_module_integrity_check_embedded;
    api.module_self_test = &abi::pqcore_module_self_test;
    api.module_instantiate_drbg = &abi::pqcore_module_instantiate_drbg;
    api.module_finalize = &abi::pqcore_module_finalize;
    api.module_declare_entropy_source = &abi::pqcore_module_declare_entropy_source;
    api.module_sha256 = &abi::pqcore_module_sha256;
    api.module_sha3_256 = &abi::pqcore_module_sha3_256;
    api.module_shake128 = &abi::pqcore_module_shake128;
    api.module_shake256 = &abi::pqcore_module_shake256;
    api.module_keccak_permute = &abi::pqcore_module_keccak_permute;
    api.module_set_entropy_callback = &abi::pqcore_module_set_entropy_callback;
    api.module_random_bytes = &abi::pqcore_module_random_bytes;
    api.module_reseed = &abi::pqcore_module_reseed;
    api.module_zeroize = &abi::pqcore_module_zeroize;
    api.module_last_error = &abi::pqcore_module_last_error;
    api.fndsa512_keygen = &abi::pqcore_fndsa512_keygen;
    api.fndsa512_sign = &abi::pqcore_fndsa512_sign;
    api.fndsa512_verify = &abi::pqcore_fndsa512_verify;
    api.fndsa1024_keygen = &abi::pqcore_fndsa1024_keygen;
    api.fndsa1024_sign = &abi::pqcore_fndsa1024_sign;
    api.fndsa1024_verify = &abi::pqcore_fndsa1024_verify;
    api.hqc128_keygen = &abi::pqcore_hqc128_keygen;
    api.hqc128_encaps = &abi::pqcore_hqc128_encaps;
    api.hqc128_decaps = &abi::pqcore_hqc128_decaps;
    api.hqc192_keygen = &abi::pqcore_hqc192_keygen;
    api.hqc192_encaps = &abi::pqcore_hqc192_encaps;
    api.hqc192_decaps = &abi::pqcore_hqc192_decaps;
    api.hqc256_keygen = &abi::pqcore_hqc256_keygen;
    api.hqc256_encaps = &abi::pqcore_hqc256_encaps;
    api.hqc256_decaps = &abi::pqcore_hqc256_decaps;
    api.lms_verify = &abi::pqcore_lms_verify;
    api.hss_verify = &abi::pqcore_hss_verify;
    api.hss_public_key_levels = &abi::pqcore_hss_public_key_levels;
    api.mldsa44_keygen = &abi::pqcore_mldsa44_keygen;
    api.mldsa44_sign = &abi::pqcore_mldsa44_sign;
    api.mldsa44_verify = &abi::pqcore_mldsa44_verify;
    api.mldsa65_keygen = &abi::pqcore_mldsa65_keygen;
    api.mldsa65_sign = &abi::pqcore_mldsa65_sign;
    api.mldsa65_verify = &abi::pqcore_mldsa65_verify;
    api.mldsa87_keygen = &abi::pqcore_mldsa87_keygen;
    api.mldsa87_sign = &abi::pqcore_mldsa87_sign;
    api.mldsa87_verify = &abi::pqcore_mldsa87_verify;
    api.mlkem512_keygen = &abi::pqcore_mlkem512_keygen;
    api.mlkem512_encaps = &abi::pqcore_mlkem512_encaps;
    api.mlkem512_decaps = &abi::pqcore_mlkem512_decaps;
    api.mlkem768_keygen = &abi::pqcore_mlkem768_keygen;
    api.mlkem768_encaps = &abi::pqcore_mlkem768_encaps;
    api.mlkem768_decaps = &abi::pqcore_mlkem768_decaps;
    api.mlkem1024_keygen = &abi::pqcore_mlkem1024_keygen;
    api.mlkem1024_encaps = &abi::pqcore_mlkem1024_encaps;
    api.mlkem1024_decaps = &abi::pqcore_mlkem1024_decaps;
    api.mlkem512_export_public = &abi::pqcore_mlkem512_export_public;
    api.mlkem768_export_public = &abi::pqcore_mlkem768_export_public;
    api.mlkem1024_export_public = &abi::pqcore_mlkem1024_export_public;
    api.slhdsa128s_keygen = &abi::pqcore_slhdsa128s_keygen;
    api.slhdsa128s_sign = &abi::pqcore_slhdsa128s_sign;
    api.slhdsa128s_verify = &abi::pqcore_slhdsa128s_verify;
    api.slhdsa128f_keygen = &abi::pqcore_slhdsa128f_keygen;
    api.slhdsa128f_sign = &abi::pqcore_slhdsa128f_sign;
    api.slhdsa128f_verify = &abi::pqcore_slhdsa128f_verify;
    api.slhdsa192s_keygen = &abi::pqcore_slhdsa192s_keygen;
    api.slhdsa192s_sign = &abi::pqcore_slhdsa192s_sign;
    api.slhdsa192s_verify = &abi::pqcore_slhdsa192s_verify;
    api.slhdsa192f_keygen = &abi::pqcore_slhdsa192f_keygen;
    api.slhdsa192f_sign = &abi::pqcore_slhdsa192f_sign;
    api.slhdsa192f_verify = &abi::pqcore_slhdsa192f_verify;
    api.slhdsa256s_keygen = &abi::pqcore_slhdsa256s_keygen;
    api.slhdsa256s_sign = &abi::pqcore_slhdsa256s_sign;
    api.slhdsa256s_verify = &abi::pqcore_slhdsa256s_verify;
    api.slhdsa256f_keygen = &abi::pqcore_slhdsa256f_keygen;
    api.slhdsa256f_sign = &abi::pqcore_slhdsa256f_sign;
    api.slhdsa256f_verify = &abi::pqcore_slhdsa256f_verify;
    api.slhdsa_shake128s_keygen = &abi::pqcore_slhdsa_shake128s_keygen;
    api.slhdsa_shake128s_sign = &abi::pqcore_slhdsa_shake128s_sign;
    api.slhdsa_shake128s_verify = &abi::pqcore_slhdsa_shake128s_verify;
    api.slhdsa_shake128f_keygen = &abi::pqcore_slhdsa_shake128f_keygen;
    api.slhdsa_shake128f_sign = &abi::pqcore_slhdsa_shake128f_sign;
    api.slhdsa_shake128f_verify = &abi::pqcore_slhdsa_shake128f_verify;
    api.slhdsa_shake192s_keygen = &abi::pqcore_slhdsa_shake192s_keygen;
    api.slhdsa_shake192s_sign = &abi::pqcore_slhdsa_shake192s_sign;
    api.slhdsa_shake192s_verify = &abi::pqcore_slhdsa_shake192s_verify;
    api.slhdsa_shake192f_keygen = &abi::pqcore_slhdsa_shake192f_keygen;
    api.slhdsa_shake192f_sign = &abi::pqcore_slhdsa_shake192f_sign;
    api.slhdsa_shake192f_verify = &abi::pqcore_slhdsa_shake192f_verify;
    api.slhdsa_shake256s_keygen = &abi::pqcore_slhdsa_shake256s_keygen;
    api.slhdsa_shake256s_sign = &abi::pqcore_slhdsa_shake256s_sign;
    api.slhdsa_shake256s_verify = &abi::pqcore_slhdsa_shake256s_verify;
    api.slhdsa_shake256f_keygen = &abi::pqcore_slhdsa_shake256f_keygen;
    api.slhdsa_shake256f_sign = &abi::pqcore_slhdsa_shake256f_sign;
    api.slhdsa_shake256f_verify = &abi::pqcore_slhdsa_shake256f_verify;
    api.slhdsa128f_hash_sign = &abi::pqcore_slhdsa128f_hash_sign;
    api.slhdsa128f_hash_verify = &abi::pqcore_slhdsa128f_hash_verify;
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
