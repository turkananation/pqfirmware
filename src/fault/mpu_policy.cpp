#include "pqfw/fault/mpu_policy.hpp"

namespace pqfw {
namespace fault {

Result<void> MpuPolicy::add_region(uptr base, u32 size, MpuAccess access,
                                   u32 id) noexcept {
  if (count_ >= kMaxRegions) {
    return Error::kOutOfRange;
  }
  if (size == 0U || !is_power_of_two(size)) {
    return Error::kInvalidArgument;
  }
  regions_[count_] = MpuRegion{base, size, access, id};
  ++count_;
  return {};
}

usize MpuPolicy::writable_executable_count() const noexcept {
  usize count = 0U;
  for (usize index = 0U; index < count_; ++index) {
    if (regions_[index].access == MpuAccess::kReadWriteExecute) {
      ++count;
    }
  }
  return count;
}

Result<void> MpuPolicy::validate() const noexcept {
  if (count_ == 0U) {
    return Error::kInvalidState;
  }
  for (usize index = 0U; index < count_; ++index) {
    const MpuRegion& region = regions_[index];
    // ARMv7-M MPU requires at least 32 bytes and power-of-two size.
    if (region.size < 32U || !is_power_of_two(region.size)) {
      return Error::kInvalidArgument;
    }
    if ((region.base % region.size) != 0U) {
      return Error::kInvalidArgument;
    }
    if (region.access == MpuAccess::kReadWriteExecute) {
      return Error::kPolicyDenied;
    }
    const uptr end = region.base + region.size;
    if (end < region.base) {
      return Error::kOverflow;
    }
    for (usize other = index + 1U; other < count_; ++other) {
      const MpuRegion& candidate = regions_[other];
      const uptr candidate_end = candidate.base + candidate.size;
      if (candidate_end < candidate.base) {
        return Error::kOverflow;
      }
      if (region.base < candidate_end && candidate.base < end) {
        return Error::kPolicyDenied;
      }
    }
    // ADR 0008: region id 1 is the stack. It may never exceed the declared
    // platform budget. On Cortex-M the whole stack must be one power-of-two
    // MPU region (checked above), which is why the ARM platform keeps the
    // 64 KiB floor; the RV32 PMP (TOR) has no such constraint.
    if (region.id == 1U && region.size > pqfw::kStackBudgetBytes) {
      return Error::kPolicyDenied;
    }
  }
  return {};
}

Result<void> MpuPolicy::apply() const noexcept {
  const Result<void> validity = validate();
  if (validity.is_err()) {
    return validity;
  }
  // No MPU exists in the host simulation; a target BSP overrides this.
  return Error::kUnsupported;
}

MpuPolicy make_default_policy() noexcept {
  MpuPolicy policy;
  // Region ids: 0 code, 1 stack, 2 CSP, 3 canary, 4 MMIO.
  const Result<void> code =
      policy.add_region(0x10000000U, 0x00010000U, MpuAccess::kReadExecute, 0U);
  const Result<void> stack = policy.add_region(
      0x20000000U, static_cast<u32>(pqfw::kStackBudgetBytes),
      MpuAccess::kReadWrite, 1U);
  const Result<void> csp = policy.add_region(
      0x20040000U, static_cast<u32>(pqfw::kCspRegionBytes),
      MpuAccess::kReadWrite, 2U);
  const Result<void> canary = policy.add_region(
      0x20044000U, static_cast<u32>(pqfw::kCanaryPageBytes),
      MpuAccess::kReadOnly, 3U);
  const Result<void> mmio =
      policy.add_region(0x30000000U, 0x00010000U, MpuAccess::kReadWrite, 4U);
  // The default policy is a compile-time constant set; a failed registration
  // means the table capacity drifted.
  if (code.is_err() || stack.is_err() || csp.is_err() || canary.is_err() ||
      mmio.is_err()) {
    trap();
  }
  return policy;
}

}  // namespace fault
}  // namespace pqfw
