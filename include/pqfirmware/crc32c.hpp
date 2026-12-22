#ifndef PQFirmware_CRC32C_HPP
#define PQFirmware_CRC32C_HPP

#include <cstddef>
#include <cstdint>

namespace pqfirmware {

// CRC-32C (Castagnoli), the checksum used by the pqforge_hal transport frame:
// reflected polynomial 0x82F63B78, initial value 0xFFFFFFFF, final XOR
// 0xFFFFFFFF. The bitwise form is used on purpose: no table, no allocation,
// and a fixed eight-iteration inner loop.
inline constexpr std::uint32_t kCrc32cPolynomial = 0x82F63B78U;
// Check value for the ASCII string "123456789".
inline constexpr std::uint32_t kCrc32cCheck = 0xE3069283U;

[[nodiscard]] constexpr std::uint32_t crc32c_update(std::uint32_t crc,
                                                   std::uint8_t byte) noexcept {
  crc ^= static_cast<std::uint32_t>(byte);
  for (std::uint32_t bit = 0U; bit < 8U; ++bit) {
    if ((crc & 1U) != 0U) {
      crc = (crc >> 1U) ^ kCrc32cPolynomial;
    } else {
      crc >>= 1U;
    }
  }
  return crc;
}

[[nodiscard]] constexpr std::uint32_t crc32c(const std::uint8_t* bytes,
                                             std::size_t length) noexcept {
  std::uint32_t crc = 0xFFFFFFFFU;
  for (std::size_t index = 0U; index < length; ++index) {
    crc = crc32c_update(crc, bytes[index]);
  }
  return ~crc;
}

// CRC over a sequence of 32-bit words in their canonical wire order: each word
// contributes its most significant byte first. The order is fixed so the
// checksum does not depend on host endianness, matching the big-endian
// pqforge_hal frame convention.
[[nodiscard]] constexpr std::uint32_t crc32c_words(const std::uint32_t* words,
                                                  std::size_t count) noexcept {
  std::uint32_t crc = 0xFFFFFFFFU;
  for (std::size_t index = 0U; index < count; ++index) {
    const std::uint32_t word = words[index];
    crc = crc32c_update(crc, static_cast<std::uint8_t>((word >> 24U) & 0xFFU));
    crc = crc32c_update(crc, static_cast<std::uint8_t>((word >> 16U) & 0xFFU));
    crc = crc32c_update(crc, static_cast<std::uint8_t>((word >> 8U) & 0xFFU));
    crc = crc32c_update(crc, static_cast<std::uint8_t>(word & 0xFFU));
  }
  return ~crc;
}

}  // namespace pqfirmware

#endif  // PQFirmware_CRC32C_HPP
