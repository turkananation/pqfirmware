#ifndef PQFW_FAULT_FI_GUARDS_HPP
#define PQFW_FAULT_FI_GUARDS_HPP

// Control-flow integrity step tokens.
//
// A security-critical sequence initializes a token, mixes a fixed step
// constant at every stage, and validates against the expected final constant.
// A skipped, repeated, or reordered step produces a mismatch.
//
// The mixer is order sensitive on purpose: a plain XOR chain cannot detect a
// swap of two steps because XOR is commutative. The architecture sketch shows
// XOR; this implementation rotates and adds a constant after each XOR, which
// preserves the "monotonic token chain" intent and additionally rejects
// reordering. Constants must never be reused across different sequences.

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fault {

constexpr u32 cfi_mix(u32 token, u32 step_constant) noexcept {
  return rotate_left32(token ^ step_constant, 7U) + 0x9E3779B9U;
}

// CFI token chain for the fault entry path.
inline constexpr u32 kFaultCfiInitial = 0x5A5A1234U;
inline constexpr u32 kFaultCfiStepDispatch = 0x0F0F0F0FU;
inline constexpr u32 kFaultCfiStepLatch = 0x3333CCCCU;
inline constexpr u32 kFaultCfiFinal =
    cfi_mix(cfi_mix(kFaultCfiInitial, kFaultCfiStepDispatch), kFaultCfiStepLatch);

// CFI token chain for the signed-leaf handoff: reserve, compare, sign, commit.
// A skipped or reordered step (fault-injected control flow) cannot produce the
// final token, so the handoff latches instead of signing.
inline constexpr u32 kHandoffCfiInitial = 0x1D0A5EEDU;
inline constexpr u32 kHandoffCfiStepReserve = 0x2468ACE0U;
inline constexpr u32 kHandoffCfiStepCompare = 0x0BADF00DU;
inline constexpr u32 kHandoffCfiStepSign = 0x600DCAFEU;
inline constexpr u32 kHandoffCfiStepCommit = 0x13579BDFU;
inline constexpr u32 kHandoffCfiAfterReserve =
    cfi_mix(kHandoffCfiInitial, kHandoffCfiStepReserve);
inline constexpr u32 kHandoffCfiAfterCompare =
    cfi_mix(kHandoffCfiAfterReserve, kHandoffCfiStepCompare);
inline constexpr u32 kHandoffCfiAfterSign =
    cfi_mix(kHandoffCfiAfterCompare, kHandoffCfiStepSign);
inline constexpr u32 kHandoffCfiFinal =
    cfi_mix(kHandoffCfiAfterSign, kHandoffCfiStepCommit);

class CfiTokenGuard {
 public:
  constexpr explicit CfiTokenGuard(u32 initial_token) noexcept
      : expected_token_(initial_token), steps_(0U) {}

  constexpr void step(u32 step_constant) noexcept {
    expected_token_ = cfi_mix(expected_token_, step_constant);
    if (steps_ != 0xFFFFFFFFU) {
      ++steps_;
    }
  }

  [[nodiscard]] constexpr bool validate(u32 final_constant) const noexcept {
    return expected_token_ == final_constant;
  }

  [[nodiscard]] constexpr u32 token() const noexcept { return expected_token_; }
  [[nodiscard]] constexpr u32 steps() const noexcept { return steps_; }

 private:
  u32 expected_token_;
  u32 steps_;
};

// Scope guard that validates the chain on destruction unless disarmed.
// The violation handler is a plain function pointer: no allocation, no
// std::function, no exceptions.
class CfiScopeGuard {
 public:
  using ViolationHandler = void (*)(void* context) noexcept;

  CfiScopeGuard(u32 initial_token, u32 final_constant,
                ViolationHandler handler, void* context) noexcept
      : token_(initial_token), final_(final_constant), handler_(handler),
        context_(context), armed_(true) {}

  CfiScopeGuard(const CfiScopeGuard&) = delete;
  CfiScopeGuard& operator=(const CfiScopeGuard&) = delete;
  CfiScopeGuard(CfiScopeGuard&&) = delete;
  CfiScopeGuard& operator=(CfiScopeGuard&&) = delete;

  ~CfiScopeGuard() {
    if (armed_ && !token_.validate(final_) && handler_ != nullptr) {
      handler_(context_);
    }
  }

  void step(u32 step_constant) noexcept { token_.step(step_constant); }
  void disarm() noexcept { armed_ = false; }
  [[nodiscard]] bool valid() const noexcept { return token_.validate(final_); }

 private:
  CfiTokenGuard token_;
  u32 final_;
  ViolationHandler handler_;
  void* context_;
  bool armed_;
};

}  // namespace fault
}  // namespace pqfw

#endif  // PQFW_FAULT_FI_GUARDS_HPP
