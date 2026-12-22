#ifndef PQFW_CORE_ZEROIZE_HPP
#define PQFW_CORE_ZEROIZE_HPP

// Guaranteed zeroization of secret material.
//
// Dead-store elimination is defeated by writing through a volatile pointer
// and by an empty inline-asm statement with a memory clobber. The byte
// pattern is 0xAA -> 0x55 -> 0x00 so a single stuck-at fault cannot leave a
// previous secret byte in place.
//
// MISRA deviation DEV-ZERO-001: reinterpret_cast to volatile byte pointer is
// confined to this header (and bsp/common/reg_accessor.hpp for MMIO).

#include <cstddef>
#include <type_traits>

#include "pqfw/core/types.hpp"

namespace pqfw {

// Bytes: 0xAA, 0x55, 0x00 per byte, then a compiler barrier.
inline void secure_zeroize_bytes(volatile u8* bytes, usize length) noexcept {
  for (usize index = 0U; index < length; ++index) {
    bytes[index] = 0xAAU;
    bytes[index] = 0x55U;
    bytes[index] = 0x00U;
  }
#if defined(__GNUC__) || defined(__clang__)
  __asm__ volatile("" : : "r"(bytes) : "memory");
#endif
}

template <typename T>
void secure_zeroize(T* object) noexcept {
  static_assert(std::is_trivially_copyable<T>::value,
                "zeroization requires a trivially copyable type");
  static_assert(!std::is_const<T>::value, "zeroization requires mutable storage");
  secure_zeroize_bytes(reinterpret_cast<volatile u8*>(object), sizeof(T));
}

template <typename T>
void secure_zeroize_array(T* objects, usize count) noexcept {
  static_assert(std::is_trivially_copyable<T>::value,
                "zeroization requires a trivially copyable type");
  static_assert(!std::is_const<T>::value, "zeroization requires mutable storage");
  if (count > (static_cast<usize>(-1) / sizeof(T))) {
    trap();
  }
  secure_zeroize_bytes(reinterpret_cast<volatile u8*>(objects), count * sizeof(T));
}

// Reads the object back byte-wise and reports whether every byte is zero.
// The read is volatile so the compiler cannot reuse a cached value.
template <typename T>
bool is_zeroized(const T* object) noexcept {
  const volatile u8* bytes = reinterpret_cast<const volatile u8*>(object);
  u8 accumulated = 0U;
  for (usize index = 0U; index < sizeof(T); ++index) {
    accumulated = static_cast<u8>(accumulated | bytes[index]);
  }
  return accumulated == 0U;
}

// RAII scope guard: scrubs its value on destruction. Non-copyable and
// non-movable so a secret is never duplicated implicitly.
template <typename T>
class Zeroizing {
 public:
  static_assert(std::is_trivially_copyable<T>::value,
                "Zeroizing requires a trivially copyable type");

  constexpr explicit Zeroizing(T value) noexcept : value_(value) {}
  Zeroizing(const Zeroizing&) = delete;
  Zeroizing& operator=(const Zeroizing&) = delete;
  Zeroizing(Zeroizing&&) = delete;
  Zeroizing& operator=(Zeroizing&&) = delete;
  ~Zeroizing() { secure_zeroize(&value_); }

  constexpr T& get() noexcept { return value_; }
  constexpr const T& get() const noexcept { return value_; }

 private:
  T value_;
};

template <typename T>
using SecretGuard = Zeroizing<T>;

}  // namespace pqfw

#endif  // PQFW_CORE_ZEROIZE_HPP
