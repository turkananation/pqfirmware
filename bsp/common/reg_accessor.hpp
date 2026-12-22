#ifndef PQFW_BSP_COMMON_REG_ACCESSOR_HPP
#define PQFW_BSP_COMMON_REG_ACCESSOR_HPP

// Typed MMIO register accessors (32-bit and 8-bit).
//
// MISRA deviation DEV-MMIO-001: the integer-to-volatile-pointer conversion is
// confined to Reg32::pointer() and Reg8::pointer(). No other firmware code
// performs it. Accesses are volatile, naturally aligned, and never wider than
// the register.

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace bsp {

// Byte-wide register, for devices whose registers are 1 byte apart (for
// example the 16550 UART). 8-bit registers have no alignment constraint.
template <uptr Address>
class Reg8 {
 public:
  [[nodiscard]] static u8 read() noexcept { return *pointer(); }
  static void write(u8 value) noexcept { *pointer() = value; }

  [[nodiscard]] static constexpr uptr address() noexcept { return Address; }

 private:
  static volatile u8* pointer() noexcept {
    // DEV-MMIO-001: sanctioned conversion for byte-wide registers.
    return reinterpret_cast<volatile u8*>(Address);
  }
};

template <uptr Address>
class Reg32 {
 public:
  static_assert(Address % alignof(u32) == 0U,
                "MMIO register address must be 4-byte aligned");
  static_assert(sizeof(uptr) == sizeof(void*),
                "uptr must be able to hold a pointer");

  [[nodiscard]] static u32 read() noexcept { return *pointer(); }
  static void write(u32 value) noexcept { *pointer() = value; }

  // Read-modify-write helpers. Only use where the hardware has no
  // interrupt-safe set/clear register; document the serialization.
  static void set_bits(u32 mask) noexcept { write(read() | mask); }
  static void clear_bits(u32 mask) noexcept { write(read() & ~mask); }

  [[nodiscard]] static constexpr uptr address() noexcept { return Address; }

 private:
  static volatile u32* pointer() noexcept {
    // DEV-MMIO-001: the single sanctioned conversion in the firmware.
    return reinterpret_cast<volatile u32*>(Address);
  }
};

// Compile-time check that a register offset lies inside a window.
constexpr bool offset_in_window(u32 offset, u32 window_offset, u32 window_bytes,
                                u32 access_bytes) noexcept {
  if (offset < window_offset) {
    return false;
  }
  const u32 relative = offset - window_offset;
  return relative <= window_bytes && access_bytes <= window_bytes - relative;
}

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_COMMON_REG_ACCESSOR_HPP
