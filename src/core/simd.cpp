#include "pqfw/core/simd.hpp"

#if defined(__AVX2__)
#include <immintrin.h>
#elif defined(__SSE2__)
#include <emmintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

namespace pqfw {

u32 ct_xor_accumulate(const u32* left, const u32* right, usize count,
                      SimdStats* stats) noexcept {
  u32 accumulated = 0U;
  u32 words = 0U;
  u32 vector_ops = 0U;
  if (left != nullptr && right != nullptr) {
    usize index = 0U;
#if defined(__AVX2__)
    for (; index + 8U <= count; index += 8U) {
      const __m256i a =
          _mm256_loadu_si256(reinterpret_cast<const __m256i*>(left + index));
      const __m256i b =
          _mm256_loadu_si256(reinterpret_cast<const __m256i*>(right + index));
      alignas(32) u32 lanes[8];
      _mm256_store_si256(reinterpret_cast<__m256i*>(lanes),
                         _mm256_xor_si256(a, b));
      for (u32 lane = 0U; lane < 8U; ++lane) {
        accumulated |= lanes[lane];
      }
      words += 8U;
      ++vector_ops;
    }
#elif defined(__SSE2__)
    for (; index + 4U <= count; index += 4U) {
      const __m128i a =
          _mm_loadu_si128(reinterpret_cast<const __m128i*>(left + index));
      const __m128i b =
          _mm_loadu_si128(reinterpret_cast<const __m128i*>(right + index));
      alignas(16) u32 lanes[4];
      _mm_store_si128(reinterpret_cast<__m128i*>(lanes), _mm_xor_si128(a, b));
      for (u32 lane = 0U; lane < 4U; ++lane) {
        accumulated |= lanes[lane];
      }
      words += 4U;
      ++vector_ops;
    }
#elif defined(__ARM_NEON)
    for (; index + 4U <= count; index += 4U) {
      const uint32x4_t a = vld1q_u32(left + index);
      const uint32x4_t b = vld1q_u32(right + index);
      alignas(16) u32 lanes[4];
      vst1q_u32(lanes, veorq_u32(a, b));
      for (u32 lane = 0U; lane < 4U; ++lane) {
        accumulated |= lanes[lane];
      }
      words += 4U;
      ++vector_ops;
    }
#endif
    for (; index < count; ++index) {
      accumulated |= left[index] ^ right[index];
      ++words;
    }
  }
  if (stats != nullptr) {
    stats->words = words;
    stats->vector_ops = vector_ops;
  }
  return accumulated;
}

}  // namespace pqfw
