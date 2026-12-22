// Fault injection: FIPS state encoding.
//
// Every single-bit flip of every documented state constant must fail to
// match any other documented state, and a corrupted primary copy must be
// detected by the dual-rail check before the state is interpreted.

#include "pqfw/fips/fsm.hpp"
#include "test_support.hpp"

namespace {

using pqfw::fips::FipsEvent;
using pqfw::fips::FipsFsm;
using pqfw::fips::FipsState;

constexpr FipsState kStates[] = {
    FipsState::kPowerOn,        FipsState::kEarlyHwInit,
    FipsState::kIntegrityCheck, FipsState::kPreOpSelfTests,
    FipsState::kOperational,    FipsState::kZeroizing,
    FipsState::kErrorLatched,
};
constexpr pqfw::usize kStateCount = sizeof(kStates) / sizeof(kStates[0]);

bool drive_to_operational(FipsFsm& fsm) {
  return fsm.process(FipsEvent::kResetVectorComplete).is_ok() &&
         fsm.process(FipsEvent::kClockStable).is_ok() &&
         fsm.process(FipsEvent::kIntegrityPass).is_ok() &&
         fsm.process(FipsEvent::kSelfTestsPass).is_ok();
}

}  // namespace

void test_fi_fsm_bitflip() {
  for (pqfw::usize state = 0U; state < kStateCount; ++state) {
    const pqfw::u32 original = pqfw::fips::state_value(kStates[state]);
    for (pqfw::u32 bit = 0U; bit < 32U; ++bit) {
      const pqfw::u32 flipped = original ^ (1U << bit);
      PQFW_CHECK(pqfw::hamming_distance32(original, flipped) == 1U);
      // Minimum distance is 12, so a one-bit flip can never alias another
      // state constant.
      for (pqfw::usize other = 0U; other < kStateCount; ++other) {
        PQFW_CHECK(flipped != pqfw::fips::state_value(kStates[other]));
      }
    }
  }

#if defined(PQFW_FAULT_INJECTION)
  FipsFsm fsm;
  PQFW_CHECK(drive_to_operational(fsm));
  PQFW_CHECK(fsm.is_operational());
  fsm.inject_state_corruption_for_test(
      pqfw::fips::state_value(FipsState::kOperational) ^ 1U);
  PQFW_CHECK(!fsm.is_consistent());
  PQFW_CHECK(fsm.process(FipsEvent::kZeroizeCommand).error() ==
             pqfw::Error::kIntegrityFailed);
  PQFW_CHECK(fsm.is_faulted());

  // Even a valid other state constant is rejected when the shadow disagrees.
  FipsFsm second;
  PQFW_CHECK(drive_to_operational(second));
  second.inject_state_corruption_for_test(
      pqfw::fips::state_value(FipsState::kErrorLatched));
  PQFW_CHECK(!second.is_consistent());
  PQFW_CHECK(second.process(FipsEvent::kZeroizeCommand).error() ==
             pqfw::Error::kIntegrityFailed);
#endif
}
