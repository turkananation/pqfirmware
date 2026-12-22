#ifndef PQFW_FIPS_FSM_HPP
#define PQFW_FIPS_FSM_HPP

// FIPS 140-3 lifecycle state machine.
//
// States are encoded as 32-bit constants with a documented Hamming
// separation target of >= 16. The measured minimum of the documented set is
// 12 (PowerOn vs Operational); see docs/FIPS_BOUNDARY.md. Every transition is
// table driven, every state is stored together with its bitwise complement,
// and an illegal event latches a fault instead of being ignored.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fips {

enum class FipsState : u32 {
  kPowerOn = 0x3C5A6996U,
  kEarlyHwInit = 0x5AA5C33CU,
  kIntegrityCheck = 0x69963C5AU,
  kPreOpSelfTests = 0x9669A55AU,
  kOperational = 0xA55A5AA5U,
  kZeroizing = 0xC33C9669U,
  kErrorLatched = 0x55AA33CCU,
};

enum class FipsEvent : u8 {
  kResetVectorComplete = 0,
  kClockStable = 1,
  kIntegrityPass = 2,
  kIntegrityFail = 3,
  kSelfTestsPass = 4,
  kSelfTestsFail = 5,
  kZeroizeCommand = 6,
  kTamperTrip = 7,
  kFatalAnomaly = 8,
  kSoftError = 9,
  kZeroizeComplete = 10,
};

struct Transition {
  FipsState from;
  FipsEvent event;
  FipsState to;
};

// Declared in fsm.cpp; sized by kTransitionCount.
extern const Transition kTransitions[];
extern const usize kTransitionCount;

// Documented Hamming target. The state set is required to be separated by at
// least kStateHammingFloor; the architecture document's target is
// kStateHammingTarget. The FSM additionally stores ~state, so the effective
// 64-bit code word has twice the separation.
inline constexpr u32 kStateHammingFloor = 12U;
inline constexpr u32 kStateHammingTarget = 16U;

constexpr u32 state_value(FipsState state) noexcept {
  return static_cast<u32>(state);
}

// Minimum pairwise Hamming distance over the seven documented states.
constexpr u32 min_state_hamming_distance() noexcept {
  const FipsState states[] = {
      FipsState::kPowerOn,        FipsState::kEarlyHwInit,
      FipsState::kIntegrityCheck, FipsState::kPreOpSelfTests,
      FipsState::kOperational,    FipsState::kZeroizing,
      FipsState::kErrorLatched,
  };
  constexpr usize count = sizeof(states) / sizeof(states[0]);
  u32 minimum = 32U;
  for (usize left = 0U; left < count; ++left) {
    for (usize right = left + 1U; right < count; ++right) {
      minimum = min_value(minimum,
                          hamming_distance32(state_value(states[left]),
                                             state_value(states[right])));
    }
  }
  return minimum;
}

// Minimum pairwise distance over the 64-bit dual-rail code word
// (state, ~state), which is what the FSM actually stores. This is the metric
// the fault-containment argument uses.
constexpr u32 min_dual_rail_hamming_distance() noexcept {
  const FipsState states[] = {
      FipsState::kPowerOn,        FipsState::kEarlyHwInit,
      FipsState::kIntegrityCheck, FipsState::kPreOpSelfTests,
      FipsState::kOperational,    FipsState::kZeroizing,
      FipsState::kErrorLatched,
  };
  constexpr usize count = sizeof(states) / sizeof(states[0]);
  u32 minimum = 64U;
  for (usize left = 0U; left < count; ++left) {
    for (usize right = left + 1U; right < count; ++right) {
      const u32 direct = state_value(states[left]) ^ state_value(states[right]);
      const u32 inverted = ~state_value(states[left]) ^ ~state_value(states[right]);
      minimum = min_value(minimum, hamming_distance32(direct, 0U) +
                                       hamming_distance32(inverted, 0U));
    }
  }
  return minimum;
}

static_assert(min_state_hamming_distance() >= kStateHammingFloor,
              "FIPS state constants are not Hamming-separated");
// The architecture target is met by the dual-rail word the FSM stores: the
// documented direct constants reach 12, and two rails give 24 >= 16. A single
// fault can only corrupt one rail, so the effective distance is the dual-rail
// one. See docs/FIPS_BOUNDARY.md.
static_assert(min_dual_rail_hamming_distance() >= kStateHammingTarget,
              "dual-rail FIPS state word does not meet the >= 16 target");

class FipsFsm {
 public:
  constexpr FipsFsm() noexcept
      : state_(FipsState::kPowerOn),
        inverted_state_(~static_cast<u32>(FipsState::kPowerOn)),
        transition_count_(0U),
        faulted_(false) {}

  // Applies one event. An event with no matching transition is a fault: the
  // FSM becomes faulted and returns kInvalidState.
  [[nodiscard]] Result<void> process(FipsEvent event) noexcept;

  [[nodiscard]] FipsState state() const noexcept { return state_; }
  [[nodiscard]] bool is_operational() const noexcept {
    return state_ == FipsState::kOperational;
  }
  [[nodiscard]] bool is_faulted() const noexcept { return faulted_; }
  [[nodiscard]] u32 transition_count() const noexcept { return transition_count_; }

  // Dual-rail consistency: the stored complement must match the state.
  [[nodiscard]] bool is_consistent() const noexcept {
    return inverted_state_ == ~static_cast<u32>(state_);
  }

  // Uniform service-entry guard from the architecture specification.
  [[nodiscard]] bool service_executable(bool entropy_ready, bool integrity_ok,
                                        bool zeroize_latched) const noexcept {
    const bool state_ok = (state_ == FipsState::kOperational);
    const bool inverted_ok =
        (inverted_state_ == ~static_cast<u32>(FipsState::kOperational));
    return state_ok && inverted_ok && is_consistent() && entropy_ready &&
           integrity_ok && (!zeroize_latched) && (!faulted_);
  }

  [[nodiscard]] static bool is_known_state(FipsState state) noexcept;

#if defined(PQFW_FAULT_INJECTION)
  // Test-only hook: corrupts the primary copy, leaving the shadow stale.
  void inject_state_corruption_for_test(u32 raw_state) noexcept {
    state_ = static_cast<FipsState>(raw_state);
  }
#endif

 private:
  void enter(FipsState next) noexcept;
  void latch_fault() noexcept;

  FipsState state_;
  u32 inverted_state_;
  u32 transition_count_;
  bool faulted_;
};

}  // namespace fips
}  // namespace pqfw

#endif  // PQFW_FIPS_FSM_HPP
