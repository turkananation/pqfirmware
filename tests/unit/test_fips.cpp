#include "pqfw/fips/error_latch.hpp"
#include "pqfw/fips/fsm.hpp"
#include "pqfw/fips/self_test_schedule.hpp"
#include "pqfw/fips/service_indicator.hpp"
#include "test_support.hpp"

namespace {

using pqfw::fips::ErrorCode;
using pqfw::fips::ErrorLatch;
using pqfw::fips::FipsEvent;
using pqfw::fips::FipsFsm;
using pqfw::fips::FipsState;
using pqfw::fips::SelfTestId;
using pqfw::fips::SelfTestSchedule;
using pqfw::fips::ServiceIndicator;
using pqfw::fips::ServiceStatus;

bool drive_to(FipsFsm& fsm, FipsState target) {
  const auto step = [&fsm](FipsEvent event) { return fsm.process(event).is_ok(); };
  switch (target) {
    case FipsState::kPowerOn:
      return true;
    case FipsState::kEarlyHwInit:
      return step(FipsEvent::kResetVectorComplete);
    case FipsState::kIntegrityCheck:
      return step(FipsEvent::kResetVectorComplete) && step(FipsEvent::kClockStable);
    case FipsState::kPreOpSelfTests:
      return step(FipsEvent::kResetVectorComplete) &&
             step(FipsEvent::kClockStable) && step(FipsEvent::kIntegrityPass);
    case FipsState::kOperational:
      return step(FipsEvent::kResetVectorComplete) &&
             step(FipsEvent::kClockStable) && step(FipsEvent::kIntegrityPass) &&
             step(FipsEvent::kSelfTestsPass);
    case FipsState::kZeroizing:
      return step(FipsEvent::kResetVectorComplete) &&
             step(FipsEvent::kClockStable) && step(FipsEvent::kIntegrityPass) &&
             step(FipsEvent::kSelfTestsPass) && step(FipsEvent::kZeroizeCommand);
    case FipsState::kErrorLatched:
      return step(FipsEvent::kResetVectorComplete) &&
             step(FipsEvent::kClockStable) && step(FipsEvent::kIntegrityPass) &&
             step(FipsEvent::kSelfTestsPass) && step(FipsEvent::kSoftError);
  }
  return false;
}

}  // namespace

void test_fsm_legal_sequence() {
  FipsFsm fsm;
  PQFW_CHECK(fsm.state() == FipsState::kPowerOn);
  PQFW_CHECK(fsm.is_consistent());
  PQFW_CHECK(fsm.transition_count() == 0U);

  PQFW_CHECK(fsm.process(FipsEvent::kResetVectorComplete).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kEarlyHwInit);
  PQFW_CHECK(fsm.process(FipsEvent::kClockStable).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kIntegrityCheck);
  PQFW_CHECK(fsm.process(FipsEvent::kIntegrityPass).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kPreOpSelfTests);
  PQFW_CHECK(fsm.process(FipsEvent::kSelfTestsPass).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kOperational);
  PQFW_CHECK(fsm.is_operational());
  PQFW_CHECK(fsm.transition_count() == 4U);
  PQFW_CHECK(fsm.is_consistent());

  PQFW_CHECK(fsm.process(FipsEvent::kZeroizeCommand).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kZeroizing);
  PQFW_CHECK(fsm.process(FipsEvent::kZeroizeComplete).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kErrorLatched);
  PQFW_CHECK(fsm.process(FipsEvent::kZeroizeCommand).is_ok());
  PQFW_CHECK(fsm.state() == FipsState::kZeroizing);
}

void test_fsm_illegal_transitions() {
  {
    FipsFsm fsm;
    PQFW_CHECK(fsm.process(FipsEvent::kClockStable).is_err());
    PQFW_CHECK(fsm.is_faulted());
    PQFW_CHECK(fsm.process(FipsEvent::kResetVectorComplete).error() ==
               pqfw::Error::kFaultLatched);
  }
  {
    FipsFsm fsm;
    PQFW_CHECK(fsm.process(FipsEvent::kResetVectorComplete).is_ok());
    PQFW_CHECK(fsm.process(FipsEvent::kClockStable).is_ok());
    PQFW_CHECK(fsm.process(FipsEvent::kIntegrityFail).is_ok());
    PQFW_CHECK(fsm.state() == FipsState::kErrorLatched);
  }
  {
    FipsFsm fsm;
    PQFW_CHECK(fsm.process(FipsEvent::kResetVectorComplete).is_ok());
    PQFW_CHECK(fsm.process(FipsEvent::kClockStable).is_ok());
    PQFW_CHECK(fsm.process(FipsEvent::kIntegrityPass).is_ok());
    PQFW_CHECK(fsm.process(FipsEvent::kSelfTestsFail).is_ok());
    PQFW_CHECK(fsm.state() == FipsState::kErrorLatched);
  }
}

void test_fsm_transition_matrix() {
  // Every (state, event) pair: success exactly when the table has an entry,
  // and the resulting state is the table's target.
  const FipsState states[] = {
      FipsState::kPowerOn,        FipsState::kEarlyHwInit,
      FipsState::kIntegrityCheck, FipsState::kPreOpSelfTests,
      FipsState::kOperational,    FipsState::kZeroizing,
      FipsState::kErrorLatched,
  };
  const FipsEvent events[] = {
      FipsEvent::kResetVectorComplete, FipsEvent::kClockStable,
      FipsEvent::kIntegrityPass,       FipsEvent::kIntegrityFail,
      FipsEvent::kSelfTestsPass,       FipsEvent::kSelfTestsFail,
      FipsEvent::kZeroizeCommand,      FipsEvent::kTamperTrip,
      FipsEvent::kFatalAnomaly,        FipsEvent::kSoftError,
      FipsEvent::kZeroizeComplete,
  };
  constexpr pqfw::usize state_count = sizeof(states) / sizeof(states[0]);
  constexpr pqfw::usize event_count = sizeof(events) / sizeof(events[0]);

  for (pqfw::usize s = 0U; s < state_count; ++s) {
    for (pqfw::usize e = 0U; e < event_count; ++e) {
      FipsFsm fsm;
      PQFW_CHECK(drive_to(fsm, states[s]));
      PQFW_CHECK(fsm.state() == states[s]);

      bool expected = false;
      FipsState target = states[s];
      for (pqfw::usize t = 0U; t < pqfw::fips::kTransitionCount; ++t) {
        const auto& transition = pqfw::fips::kTransitions[t];
        if (transition.from == states[s] && transition.event == events[e]) {
          expected = true;
          target = transition.to;
        }
      }
      FipsFsm candidate = fsm;
      const pqfw::Result<void> result = candidate.process(events[e]);
      PQFW_CHECK(result.is_ok() == expected);
      if (expected) {
        PQFW_CHECK(candidate.state() == target);
        PQFW_CHECK(candidate.is_consistent());
      } else {
        PQFW_CHECK(candidate.is_faulted());
      }
    }
  }
}

void test_fsm_service_gate() {
  FipsFsm fsm;
  PQFW_CHECK(!fsm.service_executable(true, true, false));
  PQFW_CHECK(drive_to(fsm, FipsState::kOperational));
  PQFW_CHECK(fsm.service_executable(true, true, false));
  PQFW_CHECK(!fsm.service_executable(false, true, false));
  PQFW_CHECK(!fsm.service_executable(true, false, false));
  PQFW_CHECK(!fsm.service_executable(true, true, true));
  PQFW_CHECK(fsm.process(FipsEvent::kZeroizeCommand).is_ok());
  PQFW_CHECK(!fsm.service_executable(true, true, false));
}

void test_fsm_hamming_separation() {
  const pqfw::u32 direct = pqfw::fips::min_state_hamming_distance();
  const pqfw::u32 dual = pqfw::fips::min_dual_rail_hamming_distance();
  // The documented 32-bit constants have a measured minimum of 12
  // (PowerOn vs Operational). That is recorded, and the architecture
  // target is met by the 64-bit dual-rail word the FSM actually stores:
  // 2 x 12 = 24 >= 16. A single fault corrupts only one rail.
  PQFW_CHECK(direct == 12U);
  PQFW_CHECK(direct >= pqfw::fips::kStateHammingFloor);
  PQFW_CHECK(dual == 24U);
  PQFW_CHECK(dual >= pqfw::fips::kStateHammingTarget);
  PQFW_CHECK(pqfw::fips::kStateHammingTarget == 16U);
}

void test_service_indicator_layout() {
  using pqfw::fips::FipsState;
  const ServiceIndicator approved =
      ServiceIndicator::make(true, ServiceStatus::kSuccess, FipsState::kOperational);
  PQFW_CHECK(approved.approved());
  PQFW_CHECK((approved.raw() & 0x1U) == 0x1U);
  PQFW_CHECK(approved.status() == ServiceStatus::kSuccess);
  PQFW_CHECK(approved.state_ordinal_value() ==
             ServiceIndicator::state_ordinal(FipsState::kOperational));
  PQFW_CHECK(approved.reserved_clear());

  const ServiceIndicator denied =
      ServiceIndicator::make(false, ServiceStatus::kUnsupported, FipsState::kZeroizing);
  PQFW_CHECK(!denied.approved());
  PQFW_CHECK(denied.status() == ServiceStatus::kUnsupported);
  PQFW_CHECK(denied.state_ordinal_value() == 5U);

  // pqcore polarity: 0 approved, 1 non-approved.
  PQFW_CHECK(ServiceIndicator::from_pqcore_indicator(0U, ServiceStatus::kSuccess,
                                                     FipsState::kOperational)
                 .approved());
  PQFW_CHECK(!ServiceIndicator::from_pqcore_indicator(1U, ServiceStatus::kSuccess,
                                                      FipsState::kOperational)
                  .approved());

  // Ordinals are unique for all seven states.
  const FipsState states[] = {
      FipsState::kPowerOn,        FipsState::kEarlyHwInit,
      FipsState::kIntegrityCheck, FipsState::kPreOpSelfTests,
      FipsState::kOperational,    FipsState::kZeroizing,
      FipsState::kErrorLatched,
  };
  for (pqfw::usize left = 0U; left < 7U; ++left) {
    for (pqfw::usize right = left + 1U; right < 7U; ++right) {
      PQFW_CHECK(ServiceIndicator::state_ordinal(states[left]) !=
                 ServiceIndicator::state_ordinal(states[right]));
    }
  }
}

void test_error_latch_redundancy() {
  ErrorLatch latch;
  PQFW_CHECK(!latch.is_latched());
  PQFW_CHECK(latch.is_consistent());
  PQFW_CHECK(!latch.requires_zeroize());

  latch.latch(ErrorCode::kFsm);
  PQFW_CHECK(latch.is_latched());
  PQFW_CHECK(latch.is_consistent());
  PQFW_CHECK(latch.requires_zeroize());
  PQFW_CHECK((latch.value() & pqfw::fips::error_mask(ErrorCode::kFsm)) != 0U);

  latch.latch(ErrorCode::kIntegrity);
  PQFW_CHECK((latch.value() & pqfw::fips::error_mask(ErrorCode::kIntegrity)) != 0U);

  // Sticky.
  PQFW_CHECK((latch.value() & pqfw::fips::error_mask(ErrorCode::kFsm)) != 0U);

  PQFW_CHECK(latch.clear(false).is_err());
  PQFW_CHECK(latch.clear(true).is_ok());
  PQFW_CHECK(!latch.is_latched());
  PQFW_CHECK(!latch.requires_zeroize());

#if defined(PQFW_FAULT_INJECTION)
  ErrorLatch corrupted;
  corrupted.latch(ErrorCode::kCanary);
  corrupted.inject_corruption_for_test(0x1U);
  PQFW_CHECK(!corrupted.is_consistent());
  PQFW_CHECK(corrupted.requires_zeroize());
  PQFW_CHECK(corrupted.clear(true).is_err());
  corrupted.latch(ErrorCode::kEntropy);  // records corruption, repairs the pair
  PQFW_CHECK(corrupted.is_consistent());
  PQFW_CHECK((corrupted.value() &
              pqfw::fips::error_mask(ErrorCode::kCorruption)) != 0U);
  // A latch that recorded its own corruption can be reported but never reset.
  PQFW_CHECK(corrupted.clear(true).is_err());
#endif
}

void test_self_test_schedule() {
  SelfTestSchedule schedule;
  PQFW_CHECK(!schedule.all_boot_tests_passed());

  const pqfw::Result<SelfTestId> first = schedule.next_due(0U);
  PQFW_CHECK(first.is_ok());
  PQFW_CHECK(first.value() == SelfTestId::kCrc32cKat);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kCrc32cKat, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kSha3Kat);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kSha3Kat, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kDrbgHealth);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kDrbgHealth, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kEntropyContinuous);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kEntropyContinuous, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kCast);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kCast, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kPct);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kPct, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kIntegrity);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kIntegrity, 0U, true).is_ok());
  PQFW_CHECK(schedule.next_due(0U).value() == SelfTestId::kBootMeasure);
  PQFW_CHECK(schedule.mark_run(SelfTestId::kBootMeasure, 0U, true).is_ok());
  PQFW_CHECK(schedule.all_boot_tests_passed());
  PQFW_CHECK(!schedule.any_failed());
  PQFW_CHECK(schedule.next_due(0U).error() == pqfw::Error::kNotFound);

  // Periodic entries become due again after their period.
  PQFW_CHECK(schedule.next_due(100U).value() == SelfTestId::kEntropyContinuous);

  // A failed test stays due and marks the schedule failed.
  PQFW_CHECK(schedule.mark_run(SelfTestId::kEntropyContinuous, 100U, false).is_ok());
  PQFW_CHECK(schedule.any_failed());
  PQFW_CHECK(schedule.next_due(100U).value() == SelfTestId::kEntropyContinuous);
  PQFW_CHECK(schedule.result(SelfTestId::kEntropyContinuous) ==
             pqfw::fips::SelfTestResult::kFailed);
}
