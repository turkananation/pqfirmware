#ifndef PQFW_APP_CRYPTO_SELF_EXERCISE_HPP
#define PQFW_APP_CRYPTO_SELF_EXERCISE_HPP

// Sequential cryptographic self-exercise.
//
// Boots no crypto policy on its own; it uses the provided PQCore engine/module
// and runs keygen/encaps/decaps (KEMs) and keygen/sign/verify (signatures)
// sequentially, one algorithm at a time. Every scratch buffer is static (not
// stack) and is zeroized after each operation and on error paths.
//
// Scope (PQCore ABI-exposed): ML-KEM 512/768/1024, HQC 128/192/256,
// ML-DSA 44/65/87, SLH-DSA 128s/128f/192s/192f/256s/256f and SHAKE variants
// (12), FN-DSA 512/1024. Hash/XOF smoke: SHA-256/SHA3-256/SHAKE128/256 when
// exported. LMS/HSS are verify-only in ABI (no sign); not exercised here as
// keygen/sign. No HSS/LMS signing. No XMSS C ABI.
//
// This is a functional exercise, not a validation/certification claim.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace app {

using SelfExerciseLogFn = void (*)(void* ctx, const char* msg) noexcept;

struct SelfExerciseReport {
  u32 passed;
  u32 failed;
  u32 skipped;
  Error first_error;
};

[[nodiscard]] SelfExerciseReport run_crypto_self_exercise(
    const abi::PqcoreEngineApi& api, abi::PqcoreModule module,
    SelfExerciseLogFn log, void* log_ctx) noexcept;

}  // namespace app
}  // namespace pqfw

#endif  // PQFW_APP_CRYPTO_SELF_EXERCISE_HPP
