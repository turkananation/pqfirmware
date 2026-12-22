#ifndef PQFW_CORE_TYPES_HPP
#define PQFW_CORE_TYPES_HPP

// Fixed-width primitive vocabulary and bounded arithmetic helpers.
//
// MISRA C++:2023 orientation: only explicit fixed-width unsigned types are
// used for hardware and protocol values, every checked operation reports
// overflow instead of wrapping silently, and no helper allocates.

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace pqfw {

using u8 = std::uint8_t;
using u16 = std::uint16_t;
using u32 = std::uint32_t;
using u64 = std::uint64_t;
using i8 = std::int8_t;
using i16 = std::int16_t;
using i32 = std::int32_t;
using i64 = std::int64_t;
using usize = std::size_t;
using uptr = std::uintptr_t;

// Fail-closed trap for violated static invariants (bounds, impossible
// states). A trap is preferable to undefined behaviour on a security path.
// It is only reachable when an invariant is already broken.
[[noreturn]] inline void trap() noexcept {
#if defined(__GNUC__) || defined(__clang__)
  __builtin_trap();
#else
  for (;;) {
  }
#endif
}

template <typename T>
constexpr T min_value(T left, T right) noexcept {
  return (left < right) ? left : right;
}

template <typename T>
constexpr T max_value(T left, T right) noexcept {
  return (left > right) ? left : right;
}

template <typename T>
constexpr T clamp_value(T value, T low, T high) noexcept {
  return min_value(max_value(value, low), high);
}

constexpr u32 popcount32(u32 value) noexcept {
  u32 bits = value;
  bits = bits - ((bits >> 1U) & 0x55555555U);
  bits = (bits & 0x33333333U) + ((bits >> 2U) & 0x33333333U);
  bits = (bits + (bits >> 4U)) & 0x0F0F0F0FU;
  return (bits * 0x01010101U) >> 24U;
}

constexpr u32 hamming_distance32(u32 left, u32 right) noexcept {
  return popcount32(left ^ right);
}

constexpr u32 rotate_left32(u32 value, u32 amount) noexcept {
  const u32 shift = amount % 32U;
  if (shift == 0U) {
    return value;
  }
  return (value << shift) | (value >> (32U - shift));
}

constexpr u32 rotate_right32(u32 value, u32 amount) noexcept {
  const u32 shift = amount % 32U;
  if (shift == 0U) {
    return value;
  }
  return (value >> shift) | (value << (32U - shift));
}

// Low `width` bits set; width must be < 32.
constexpr u32 low_mask32(u32 width) noexcept {
  return (width >= 32U) ? 0xFFFFFFFFU : ((1U << width) - 1U);
}

constexpr bool is_power_of_two(u32 value) noexcept {
  return (value != 0U) && ((value & (value - 1U)) == 0U);
}

// Checked 32-bit addition. Returns true on overflow; `out` is the wrapped
// value on overflow and the exact sum otherwise.
constexpr bool add_overflow32(u32 left, u32 right, u32& out) noexcept {
  const u32 sum = left + right;
  out = sum;
  return sum < left;
}

// Checked 32-bit multiplication. Returns true on overflow.
constexpr bool mul_overflow32(u32 left, u32 right, u32& out) noexcept {
  if (left != 0U && right > (0xFFFFFFFFU / left)) {
    out = 0U;
    return true;
  }
  out = left * right;
  return false;
}

// Aligns up to a power-of-two boundary. Returns false when the alignment is
// invalid or the rounded value would overflow.
constexpr bool align_up32(u32 value, u32 alignment, u32& out) noexcept {
  if (!is_power_of_two(alignment)) {
    out = 0U;
    return false;
  }
  u32 rounded = 0U;
  if (add_overflow32(value, alignment - 1U, rounded)) {
    out = 0U;
    return false;
  }
  out = rounded & ~(alignment - 1U);
  return true;
}

// Big-endian wire helpers. The HAL transport and the boot header are both
// defined byte-wise, so these never depend on host endianness.
constexpr u16 read_be16(const u8* data) noexcept {
  return static_cast<u16>((static_cast<u32>(data[0]) << 8U) |
                          static_cast<u32>(data[1]));
}

constexpr u32 read_be32(const u8* data) noexcept {
  return (static_cast<u32>(data[0]) << 24U) |
         (static_cast<u32>(data[1]) << 16U) |
         (static_cast<u32>(data[2]) << 8U) | static_cast<u32>(data[3]);
}

constexpr void write_be16(u8* data, u16 value) noexcept {
  data[0] = static_cast<u8>((value >> 8U) & 0xFFU);
  data[1] = static_cast<u8>(value & 0xFFU);
}

constexpr void write_be32(u8* data, u32 value) noexcept {
  data[0] = static_cast<u8>((value >> 24U) & 0xFFU);
  data[1] = static_cast<u8>((value >> 16U) & 0xFFU);
  data[2] = static_cast<u8>((value >> 8U) & 0xFFU);
  data[3] = static_cast<u8>(value & 0xFFU);
}

// Little-endian helpers for byte-oriented formats that are explicitly
// little-endian (the simulation register model, test vectors).
constexpr u16 read_le16(const u8* data) noexcept {
  return static_cast<u16>(static_cast<u32>(data[0]) |
                          (static_cast<u32>(data[1]) << 8U));
}

constexpr u32 read_le32(const u8* data) noexcept {
  return static_cast<u32>(data[0]) | (static_cast<u32>(data[1]) << 8U) |
         (static_cast<u32>(data[2]) << 16U) |
         (static_cast<u32>(data[3]) << 24U);
}

constexpr void write_le16(u8* data, u16 value) noexcept {
  data[0] = static_cast<u8>(value & 0xFFU);
  data[1] = static_cast<u8>((value >> 8U) & 0xFFU);
}

constexpr void write_le32(u8* data, u32 value) noexcept {
  data[0] = static_cast<u8>(value & 0xFFU);
  data[1] = static_cast<u8>((value >> 8U) & 0xFFU);
  data[2] = static_cast<u8>((value >> 16U) & 0xFFU);
  data[3] = static_cast<u8>((value >> 24U) & 0xFFU);
}

}  // namespace pqfw

#endif  // PQFW_CORE_TYPES_HPP
