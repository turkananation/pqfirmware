#ifndef PQFW_CORE_CRC32C_HPP
#define PQFW_CORE_CRC32C_HPP

// CRC-32C (Castagnoli), reflected polynomial 0x82F63B78.
//
// Bitwise on purpose: no lookup table, no allocation, and a fixed inner loop
// of eight iterations per byte. Used for transport frames, ring side-band
// integrity, the boot header and the audit chain.

#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {

inline constexpr u32 kCrc32cPolynomial = 0x82F63B78U;

// Check value: CRC-32C of the ASCII string "123456789".
inline constexpr u32 kCrc32cCheck = 0xE3069283U;

constexpr u32 crc32c_update(u32 crc, u8 byte) noexcept {
  u32 value = crc ^ static_cast<u32>(byte);
  for (u32 bit = 0U; bit < 8U; ++bit) {
    if ((value & 1U) != 0U) {
      value = (value >> 1U) ^ kCrc32cPolynomial;
    } else {
      value >>= 1U;
    }
  }
  return value;
}

// One-shot CRC over a byte span (initial value all-ones, final complement).
constexpr u32 crc32c(ConstByteSpan bytes) noexcept {
  u32 crc = 0xFFFFFFFFU;
  for (usize index = 0U; index < bytes.size(); ++index) {
    crc = crc32c_update(crc, bytes[index]);
  }
  return ~crc;
}

// CRC over 32-bit words in big-endian wire order, independent of host
// endianness.
constexpr u32 crc32c_words(const u32* words, usize count) noexcept {
  u32 crc = 0xFFFFFFFFU;
  for (usize index = 0U; index < count; ++index) {
    const u32 word = words[index];
    crc = crc32c_update(crc, static_cast<u8>((word >> 24U) & 0xFFU));
    crc = crc32c_update(crc, static_cast<u8>((word >> 16U) & 0xFFU));
    crc = crc32c_update(crc, static_cast<u8>((word >> 8U) & 0xFFU));
    crc = crc32c_update(crc, static_cast<u8>(word & 0xFFU));
  }
  return ~crc;
}

static_assert(crc32c_update(0xFFFFFFFFU, static_cast<u8>('1')) != 0U,
              "CRC update must be constexpr-evaluable");

}  // namespace pqfw

#endif  // PQFW_CORE_CRC32C_HPP
