#ifndef PQFW_FAULT_STACK_CANARY_HPP
#define PQFW_FAULT_STACK_CANARY_HPP

// Stack canary and stack high-water measurement.
//
// The canary word sits between the stack top and the canary guard page. It is
// checked on scope exit; a mismatch traps (fail closed). The painting helpers
// let host tests measure real usage against the declared platform budget.

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fault {

inline constexpr u32 kStackCanarySeed = 0x51A9C3F7U;

constexpr u32 canary_value(u32 nonce) noexcept {
  return kStackCanarySeed ^ rotate_left32(nonce, 7U) ^ 0x9E3779B9U;
}

// Redundant check: the stored word must equal expected and its complement
// must equal ~expected.
bool check_canary(const volatile u32* guard, u32 expected) noexcept;

class StackCanary {
 public:
  explicit StackCanary(volatile u32* guard, u32 nonce) noexcept;
  StackCanary(const StackCanary&) = delete;
  StackCanary& operator=(const StackCanary&) = delete;
  StackCanary(StackCanary&&) = delete;
  StackCanary& operator=(StackCanary&&) = delete;
  ~StackCanary();

  [[nodiscard]] bool intact() const noexcept { return intact_; }

 private:
  volatile u32* guard_;
  u32 expected_;
  bool intact_;
};

// Fills a region with a known pattern. Bounded by `size`.
void paint_stack(volatile u8* base, usize size, u8 pattern) noexcept;

// Returns the number of bytes no longer holding the paint pattern, scanning
// from the low end (the stack grows down, so the untouched area is lowest).
usize measure_stack_used(const volatile u8* base, usize size, u8 pattern) noexcept;

}  // namespace fault
}  // namespace pqfw

#endif  // PQFW_FAULT_STACK_CANARY_HPP
