#ifndef PQFW_CORE_SIMD_HPP
#define PQFW_CORE_SIMD_HPP

// Explicit SIMD backend selection.
//
// The backend is chosen at build time from the compiler's target feature
// macros, never at run time: AVX2, else SSE2, else NEON, else scalar.
// RV32IMAC has no vector extension, so the RV32 image always compiles the
// scalar path. The x86-64 host build selects SSE2 at minimum.
//
// The only kernel here is a constant-time OR-of-XOR accumulator used by
// comparison code. Its counted form reports how many words went through the
// vector path, which is what the host test asserts.

#include "pqfw/core/types.hpp"

namespace pqfw {

enum class SimdBackend : u8 {
  kScalar = 0,
  kSse2 = 1,
  kAvx2 = 2,
  kNeon = 3,
};

#if defined(__AVX2__)
inline constexpr SimdBackend kSimdBackend = SimdBackend::kAvx2;
#elif defined(__SSE2__)
inline constexpr SimdBackend kSimdBackend = SimdBackend::kSse2;
#elif defined(__ARM_NEON)
inline constexpr SimdBackend kSimdBackend = SimdBackend::kNeon;
#else
inline constexpr SimdBackend kSimdBackend = SimdBackend::kScalar;
#endif

constexpr const char* simd_backend_name(SimdBackend backend) noexcept {
  switch (backend) {
    case SimdBackend::kScalar:
      return "scalar";
    case SimdBackend::kSse2:
      return "sse2";
    case SimdBackend::kAvx2:
      return "avx2";
    case SimdBackend::kNeon:
      return "neon";
  }
  return "unknown";
}

// Words the backend handles per vector operation (1 for scalar).
constexpr u32 simd_lanes(SimdBackend backend) noexcept {
  switch (backend) {
    case SimdBackend::kScalar:
      return 1U;
    case SimdBackend::kSse2:
      return 4U;
    case SimdBackend::kAvx2:
      return 8U;
    case SimdBackend::kNeon:
      return 4U;
  }
  return 1U;
}

struct SimdStats {
  u32 words;
  u32 vector_ops;
};

// Returns the OR of (left[i] ^ right[i]) for every word: a branch-free
// equality primitive. When `stats` is non-null it reports the words processed
// and the number of vector operations performed.
[[nodiscard]] u32 ct_xor_accumulate(const u32* left, const u32* right,
                                   usize count, SimdStats* stats) noexcept;

}  // namespace pqfw

#endif  // PQFW_CORE_SIMD_HPP
