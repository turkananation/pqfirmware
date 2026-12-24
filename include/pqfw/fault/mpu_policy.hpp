#ifndef PQFW_FAULT_MPU_POLICY_HPP
#define PQFW_FAULT_MPU_POLICY_HPP

// MPU/PMP region policy.
//
// The policy is a fixed table validated at build/startup: power-of-two sizes,
// size-aligned bases, no overlap, no writable-and-executable region, and the
// stack region never exceeds the declared platform budget (ADR 0008). On
// Cortex-M the stack must be one power-of-two MPU region, which is why the ARM
// platform keeps the 64 KiB floor. Applying the policy is target specific;
// the host simulation reports kUnsupported.

#include <array>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fault {

enum class MpuAccess : u8 {
  kNoAccess = 0,
  kReadOnly = 1,
  kReadWrite = 2,
  kReadExecute = 3,
  kReadWriteExecute = 4,
};

struct MpuRegion {
  uptr base;
  u32 size;
  MpuAccess access;
  u32 id;
};

class MpuPolicy {
 public:
  static constexpr usize kMaxRegions = pqfw::kMaxMpuRegions;

  constexpr MpuPolicy() noexcept : regions_{}, count_(0U) {}

  [[nodiscard]] Result<void> add_region(uptr base, u32 size, MpuAccess access,
                                       u32 id) noexcept;

  // Full structural validation. Returns the first violation found.
  [[nodiscard]] Result<void> validate() const noexcept;

  // Programs the hardware MPU. The host simulation has no MPU.
  [[nodiscard]] Result<void> apply() const noexcept;

  [[nodiscard]] usize count() const noexcept { return count_; }
  [[nodiscard]] const MpuRegion& region(usize index) const noexcept {
    return regions_[index];
  }

  // Number of regions with write and execute permission (must be zero).
  [[nodiscard]] usize writable_executable_count() const noexcept;

 private:
  std::array<MpuRegion, kMaxRegions> regions_;
  usize count_;
};

// Regions: code RX, stack RW (platform budget), CSP RW, canary RO, MMIO RW.
[[nodiscard]] MpuPolicy make_default_policy() noexcept;

}  // namespace fault
}  // namespace pqfw

#endif  // PQFW_FAULT_MPU_POLICY_HPP
