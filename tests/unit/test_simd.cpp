// SIMD backend selection: the host build must select a real vector backend and
// the counting kernel must prove it took the vector path. RV32 has no vector
// extension and is documented as scalar.

#include <array>

#include "pqfw/core/simd.hpp"
#include "test_support.hpp"

void test_simd_backend_selection() {
#if defined(__x86_64__) || defined(__i386__)
  PQFW_CHECK(pqfw::kSimdBackend == pqfw::SimdBackend::kSse2 ||
             pqfw::kSimdBackend == pqfw::SimdBackend::kAvx2);
  PQFW_CHECK(pqfw::simd_lanes(pqfw::kSimdBackend) >= 4U);
#elif defined(__ARM_NEON)
  PQFW_CHECK(pqfw::kSimdBackend == pqfw::SimdBackend::kNeon);
  PQFW_CHECK(pqfw::simd_lanes(pqfw::kSimdBackend) == 4U);
#else
  PQFW_CHECK(pqfw::kSimdBackend == pqfw::SimdBackend::kScalar);
  PQFW_CHECK(pqfw::simd_lanes(pqfw::kSimdBackend) == 1U);
#endif
  PQFW_CHECK(pqfw::simd_backend_name(pqfw::kSimdBackend)[0] != '\0');

  std::array<pqfw::u32, 17> left{};
  std::array<pqfw::u32, 17> right{};
  for (pqfw::usize index = 0U; index < left.size(); ++index) {
    left[index] = static_cast<pqfw::u32>(index) * 0x01010101U;
    right[index] = left[index];
  }
  right[9] ^= 0x80000000U;  // one differing word

  pqfw::u32 expected = 0U;
  for (pqfw::usize index = 0U; index < left.size(); ++index) {
    expected |= left[index] ^ right[index];
  }

  pqfw::SimdStats stats{};
  const pqfw::u32 difference =
      pqfw::ct_xor_accumulate(left.data(), right.data(), left.size(), &stats);
  PQFW_CHECK(difference == expected);
  PQFW_CHECK(difference != 0U);
  // The vector loop plus the scalar remainder covers every word exactly once.
  PQFW_CHECK(stats.words == left.size());
  if (pqfw::simd_lanes(pqfw::kSimdBackend) > 1U) {
    PQFW_CHECK(stats.vector_ops > 0U);
  } else {
    PQFW_CHECK(stats.vector_ops == 0U);
  }

  // Equal buffers accumulate to zero, and a null buffer is refused by
  // returning zero with no words counted (never dereferenced).
  pqfw::SimdStats equal_stats{};
  PQFW_CHECK(pqfw::ct_xor_accumulate(left.data(), left.data(), left.size(),
                                    &equal_stats) == 0U);
  PQFW_CHECK(equal_stats.words == left.size());
  pqfw::SimdStats null_stats{};
  PQFW_CHECK(pqfw::ct_xor_accumulate(nullptr, right.data(), left.size(),
                                    &null_stats) == 0U);
  PQFW_CHECK(null_stats.words == 0U);
}
