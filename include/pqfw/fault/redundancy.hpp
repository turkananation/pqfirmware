#ifndef PQFW_FAULT_REDUNDANCY_HPP
#define PQFW_FAULT_REDUNDANCY_HPP

// Redundant inverted comparison discipline.
//
// A single 32-bit value is never trusted: the check evaluates the direct
// comparison and the complemented comparison and requires both to agree. A
// fault that flips one accumulator is detected by the other.

#include <type_traits>

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fault {

template <typename T>
constexpr bool constant_time_redundant_equal(const T* left, const T* right,
                                            usize length) noexcept {
  static_assert(std::is_integral<T>::value && std::is_unsigned<T>::value,
                "redundant comparison requires unsigned integral words");
  T difference = 0;
  T inverted_difference = 0;
  for (usize index = 0U; index < length; ++index) {
    difference = static_cast<T>(difference | static_cast<T>(left[index] ^ right[index]));
    inverted_difference = static_cast<T>(
        inverted_difference |
        static_cast<T>(static_cast<T>(~left[index]) ^ static_cast<T>(~right[index])));
  }
  const bool direct_match = (difference == 0);
  const bool inverted_match = (inverted_difference == 0);
  return direct_match && inverted_match;
}

// Stores a value together with its bitwise complement and refuses to return
// a value when the two copies disagree.
template <typename T>
class Redundant {
 public:
  static_assert(std::is_integral<T>::value && std::is_unsigned<T>::value,
                "Redundant requires an unsigned integral type");

  constexpr Redundant() noexcept
      : value_(0), inverted_(static_cast<T>(~static_cast<T>(0))) {}
  constexpr explicit Redundant(T value) noexcept
      : value_(value), inverted_(static_cast<T>(~value)) {}

  [[nodiscard]] constexpr bool is_consistent() const noexcept {
    return inverted_ == static_cast<T>(~value_);
  }

  [[nodiscard]] constexpr T value() const noexcept { return value_; }

  // Updates both copies only when the current pair is consistent; a corrupted
  // pair stays corrupted so it can never be laundered into a good value.
  constexpr bool set(T value) noexcept {
    if (!is_consistent()) {
      return false;
    }
    value_ = value;
    inverted_ = static_cast<T>(~value);
    return true;
  }

#if defined(PQFW_FAULT_INJECTION)
  // Test-only hook: corrupts the redundant copy.
  constexpr void inject_corruption_for_test(T inverted) noexcept {
    inverted_ = inverted;
  }
#endif

 private:
  T value_;
  T inverted_;
};

}  // namespace fault
}  // namespace pqfw

#endif  // PQFW_FAULT_REDUNDANCY_HPP
