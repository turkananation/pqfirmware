#ifndef PQFW_FIPS_SELF_TEST_SCHEDULE_HPP
#define PQFW_FIPS_SELF_TEST_SCHEDULE_HPP

// Fixed-table self-test schedule (CAST, PCT, KATs, integrity, entropy health).
//
// The table is static: the number of tests and their periods are compile-time
// constants, so scheduling is a bounded scan with no allocation.

#include <array>
#include <cstddef>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fips {

enum class SelfTestId : u8 {
  kCrc32cKat = 0,
  kSha3Kat = 1,
  kDrbgHealth = 2,
  kEntropyContinuous = 3,
  kCast = 4,
  kPct = 5,
  kIntegrity = 6,
  kBootMeasure = 7,
};

enum class SelfTestResult : u8 {
  kNotRun = 0,
  kPassed = 1,
  kFailed = 2,
};

struct SelfTestEntry {
  SelfTestId id;
  const char* name;
  u32 period_ticks;
  bool required_at_boot;
  u32 last_run;
  SelfTestResult result;
};

class SelfTestSchedule {
 public:
  static constexpr usize kCount = 8U;

  constexpr SelfTestSchedule() noexcept
      : entries_{
            SelfTestEntry{SelfTestId::kCrc32cKat, "crc32c-kat", 0U, true, 0U,
                          SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kSha3Kat, "sha3-kat", 0U, true, 0U,
                          SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kDrbgHealth, "drbg-health", 1000U, true, 0U,
                          SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kEntropyContinuous, "entropy-continuous",
                          100U, false, 0U, SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kCast, "cast", 10000U, false, 0U,
                          SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kPct, "pct", 10000U, false, 0U,
                          SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kIntegrity, "integrity", 5000U, false, 0U,
                          SelfTestResult::kNotRun},
            SelfTestEntry{SelfTestId::kBootMeasure, "boot-measure", 0U, true, 0U,
                          SelfTestResult::kNotRun},
        } {}

  // First test that is due at `now`, or kNotFound. Bounded by kCount.
  [[nodiscard]] Result<SelfTestId> next_due(u32 now) const noexcept;

  [[nodiscard]] Result<void> mark_run(SelfTestId id, u32 now,
                                     bool passed) noexcept;

  [[nodiscard]] SelfTestResult result(SelfTestId id) const noexcept;
  [[nodiscard]] const SelfTestEntry& entry(usize index) const noexcept {
    return entries_[index];
  }
  [[nodiscard]] bool all_boot_tests_passed() const noexcept;
  [[nodiscard]] bool any_failed() const noexcept;

 private:
  [[nodiscard]] static constexpr usize index_of(SelfTestId id) noexcept {
    return static_cast<usize>(id);
  }

  std::array<SelfTestEntry, kCount> entries_;
};

static_assert(static_cast<usize>(SelfTestId::kBootMeasure) + 1U ==
                  SelfTestSchedule::kCount,
              "self-test ids must be contiguous and match the table size");

}  // namespace fips
}  // namespace pqfw

#endif  // PQFW_FIPS_SELF_TEST_SCHEDULE_HPP
