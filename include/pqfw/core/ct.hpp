#ifndef PQFW_CORE_CT_HPP
#define PQFW_CORE_CT_HPP

// Constant-time helpers.
//
// These functions are written so that the executed instruction sequence does
// not depend on secret values: no data-dependent branches, no
// secret-dependent indexing. They are a building block, not a proof; a
// disassembly review is still required (roadmap P5).

#include "pqfw/core/types.hpp"

namespace pqfw {

// 0xFFFFFFFF when the condition is true, 0 otherwise, without a branch.
constexpr u32 ct_mask(bool condition) noexcept {
  return 0U - static_cast<u32>(condition);
}

// 0xFFFFFFFF when value is zero, 0 otherwise.
constexpr u32 ct_is_zero32(u32 value) noexcept {
  // (value | -value) has its top bit set iff value is non-zero.
  return ((value | (0U - value)) >> 31U) - 1U;
}

// 0xFFFFFFFF when left == right, 0 otherwise.
constexpr u32 ct_equal32(u32 left, u32 right) noexcept {
  return ct_is_zero32(left ^ right);
}

// Branch-free select: mask all-ones returns `when_true`, zero returns
// `when_false`.
constexpr u32 ct_select32(u32 mask, u32 when_true, u32 when_false) noexcept {
  return (when_true & mask) | (when_false & ~mask);
}

// Byte-wise equality over equal-length buffers. Returns a single bool so the
// caller cannot branch on the position of the first difference.
inline bool ct_equal_bytes(const u8* left, const u8* right, usize length) noexcept {
  u32 difference = 0U;
  u32 inverted_difference = 0U;
  for (usize index = 0U; index < length; ++index) {
    difference |= static_cast<u32>(left[index] ^ right[index]);
    inverted_difference |= static_cast<u32>(
        static_cast<u8>(~left[index]) ^ static_cast<u8>(~right[index]));
  }
  // Both the direct and the complemented comparison must agree, so a fault
  // that corrupts one accumulator is still detected.
  return (difference == 0U) && (inverted_difference == 0U);
}

// Constant-time conditional copy: mask all-ones copies `source`, zero leaves
// `destination` untouched.
inline void ct_copy_if(u32 mask, const u8* source, u8* destination,
                       usize length) noexcept {
  for (usize index = 0U; index < length; ++index) {
    const u32 selected = ct_select32(mask, static_cast<u32>(source[index]),
                                     static_cast<u32>(destination[index]));
    destination[index] = static_cast<u8>(selected);
  }
}

}  // namespace pqfw

#endif  // PQFW_CORE_CT_HPP
