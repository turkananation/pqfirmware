#include "pqfw/fips/fsm.hpp"

namespace pqfw {
namespace fips {

const Transition kTransitions[] = {
    {FipsState::kPowerOn, FipsEvent::kResetVectorComplete, FipsState::kEarlyHwInit},
    {FipsState::kEarlyHwInit, FipsEvent::kClockStable, FipsState::kIntegrityCheck},
    {FipsState::kIntegrityCheck, FipsEvent::kIntegrityPass, FipsState::kPreOpSelfTests},
    {FipsState::kIntegrityCheck, FipsEvent::kIntegrityFail, FipsState::kErrorLatched},
    {FipsState::kPreOpSelfTests, FipsEvent::kSelfTestsPass, FipsState::kOperational},
    {FipsState::kPreOpSelfTests, FipsEvent::kSelfTestsFail, FipsState::kErrorLatched},
    {FipsState::kOperational, FipsEvent::kZeroizeCommand, FipsState::kZeroizing},
    {FipsState::kOperational, FipsEvent::kTamperTrip, FipsState::kZeroizing},
    {FipsState::kOperational, FipsEvent::kFatalAnomaly, FipsState::kZeroizing},
    {FipsState::kOperational, FipsEvent::kSoftError, FipsState::kErrorLatched},
    {FipsState::kZeroizing, FipsEvent::kZeroizeComplete, FipsState::kErrorLatched},
    {FipsState::kErrorLatched, FipsEvent::kZeroizeCommand, FipsState::kZeroizing},
    {FipsState::kErrorLatched, FipsEvent::kTamperTrip, FipsState::kZeroizing},
    {FipsState::kPowerOn, FipsEvent::kTamperTrip, FipsState::kZeroizing},
    {FipsState::kEarlyHwInit, FipsEvent::kTamperTrip, FipsState::kZeroizing},
    {FipsState::kIntegrityCheck, FipsEvent::kTamperTrip, FipsState::kZeroizing},
    {FipsState::kPreOpSelfTests, FipsEvent::kTamperTrip, FipsState::kZeroizing},
};

const usize kTransitionCount =
    sizeof(kTransitions) / sizeof(kTransitions[0]);

bool FipsFsm::is_known_state(FipsState state) noexcept {
  switch (state) {
    case FipsState::kPowerOn:
    case FipsState::kEarlyHwInit:
    case FipsState::kIntegrityCheck:
    case FipsState::kPreOpSelfTests:
    case FipsState::kOperational:
    case FipsState::kZeroizing:
    case FipsState::kErrorLatched:
      return true;
  }
  return false;
}

void FipsFsm::latch_fault() noexcept { faulted_ = true; }

void FipsFsm::enter(FipsState next) noexcept {
  state_ = next;
  inverted_state_ = ~static_cast<u32>(next);
  if (transition_count_ == 0xFFFFFFFFU) {
    latch_fault();
    return;
  }
  ++transition_count_;
}

Result<void> FipsFsm::process(FipsEvent event) noexcept {
  // A corrupted state word must never be interpreted, even if it happens to
  // match a transition source.
  if (!is_consistent() || !is_known_state(state_)) {
    latch_fault();
    return Error::kIntegrityFailed;
  }
  if (faulted_) {
    return Error::kFaultLatched;
  }

  bool found = false;
  FipsState next = state_;
  for (usize index = 0U; index < kTransitionCount; ++index) {
    const Transition& transition = kTransitions[index];
    if (transition.from == state_ && transition.event == event) {
      next = transition.to;
      found = true;
    }
  }
  if (!found) {
    latch_fault();
    return Error::kInvalidState;
  }
  enter(next);
  return {};
}

}  // namespace fips
}  // namespace pqfw
