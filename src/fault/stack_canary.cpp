#include "pqfw/fault/stack_canary.hpp"

namespace pqfw {
namespace fault {

bool check_canary(const volatile u32* guard, u32 expected) noexcept {
  const u32 observed = *guard;
  const bool direct = (observed == expected);
  const bool inverted = ((~observed) == (~expected));
  return direct && inverted;
}

StackCanary::StackCanary(volatile u32* guard, u32 nonce) noexcept
    : guard_(guard), expected_(canary_value(nonce)), intact_(false) {
  if (guard_ == nullptr) {
    return;
  }
  *guard_ = expected_;
  intact_ = check_canary(guard_, expected_);
}

StackCanary::~StackCanary() {
  if (guard_ != nullptr) {
    intact_ = check_canary(guard_, expected_);
    if (!intact_) {
      trap();
    }
  }
}

void paint_stack(volatile u8* base, usize size, u8 pattern) noexcept {
  if (base == nullptr) {
    return;
  }
  for (usize index = 0U; index < size; ++index) {
    base[index] = pattern;
  }
}

usize measure_stack_used(const volatile u8* base, usize size, u8 pattern) noexcept {
  if (base == nullptr) {
    return 0U;
  }
  usize untouched = 0U;
  for (usize index = 0U; index < size; ++index) {
    if (base[index] != pattern) {
      break;
    }
    ++untouched;
  }
  return size - untouched;
}

}  // namespace fault
}  // namespace pqfw
