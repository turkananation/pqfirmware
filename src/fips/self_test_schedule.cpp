#include "pqfw/fips/self_test_schedule.hpp"

namespace pqfw {
namespace fips {

Result<SelfTestId> SelfTestSchedule::next_due(u32 now) const noexcept {
  for (usize index = 0U; index < kCount; ++index) {
    const SelfTestEntry& test = entries_[index];
    if (test.period_ticks == 0U) {
      // One-shot test: due until it runs.
      if (test.result == SelfTestResult::kNotRun) {
        return test.id;
      }
      continue;
    }
    if (test.result != SelfTestResult::kPassed) {
      return test.id;
    }
    // Modular difference is wrap-safe for a monotonically increasing clock.
    const u32 elapsed = now - test.last_run;
    if (elapsed >= test.period_ticks) {
      return test.id;
    }
  }
  return Error::kNotFound;
}

Result<void> SelfTestSchedule::mark_run(SelfTestId id, u32 now,
                                        bool passed) noexcept {
  const usize index = index_of(id);
  if (index >= kCount) {
    return Error::kOutOfRange;
  }
  entries_[index].last_run = now;
  entries_[index].result =
      passed ? SelfTestResult::kPassed : SelfTestResult::kFailed;
  return {};
}

SelfTestResult SelfTestSchedule::result(SelfTestId id) const noexcept {
  const usize index = index_of(id);
  if (index >= kCount) {
    return SelfTestResult::kFailed;
  }
  return entries_[index].result;
}

bool SelfTestSchedule::all_boot_tests_passed() const noexcept {
  for (usize index = 0U; index < kCount; ++index) {
    if (entries_[index].required_at_boot &&
        entries_[index].result != SelfTestResult::kPassed) {
      return false;
    }
  }
  return true;
}

bool SelfTestSchedule::any_failed() const noexcept {
  for (usize index = 0U; index < kCount; ++index) {
    if (entries_[index].result == SelfTestResult::kFailed) {
      return true;
    }
  }
  return false;
}

}  // namespace fips
}  // namespace pqfw
