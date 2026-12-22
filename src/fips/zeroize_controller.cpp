#include "pqfw/fips/zeroize_controller.hpp"

#include "pqfw/core/zeroize.hpp"

namespace pqfw {
namespace fips {

Result<void> ZeroizeController::add_region(void* address, usize length,
                                          u32 id) noexcept {
  if (address == nullptr || length == 0U) {
    return Error::kInvalidArgument;
  }
  if (count_ >= kMaxZeroizeRegions) {
    return Error::kOutOfRange;
  }
  const uptr base = reinterpret_cast<uptr>(address);
  if (length > (~static_cast<uptr>(0U) - base)) {
    return Error::kOutOfRange;
  }
  for (usize index = 0U; index < count_; ++index) {
    if (regions_[index].id == id) {
      return Error::kInvalidArgument;
    }
  }
  regions_[count_] = ZeroizeRegion{base, length, id};
  ++count_;
  zeroized_ = false;
  return {};
}

bool ZeroizeController::verify_region(usize region_index) const noexcept {
  const volatile u8* bytes =
      reinterpret_cast<const volatile u8*>(regions_[region_index].address);
  u8 accumulated = 0U;
  for (usize index = 0U; index < regions_[region_index].length; ++index) {
    if (region_index == fault_region_ && index == fault_byte_) {
      return false;
    }
    accumulated = static_cast<u8>(accumulated | bytes[index]);
  }
  return accumulated == 0U;
}

Result<void> ZeroizeController::zeroize_all() noexcept {
  failed_ = false;
  for (usize region_index = 0U; region_index < count_; ++region_index) {
    volatile u8* bytes =
        reinterpret_cast<volatile u8*>(regions_[region_index].address);
    secure_zeroize_bytes(bytes, regions_[region_index].length);
    if (!verify_region(region_index)) {
      failed_ = true;
      zeroized_ = false;
      return Error::kZeroizeFailed;
    }
  }
  zeroized_ = true;
  return {};
}

void ZeroizeController::inject_verification_failure(usize region_index,
                                                    usize byte_index) noexcept {
  if (region_index >= count_ ||
      byte_index >= regions_[region_index].length) {
    fault_region_ = kNoFault;
    fault_byte_ = kNoFault;
    return;
  }
  fault_region_ = region_index;
  fault_byte_ = byte_index;
}

void ZeroizeController::clear_injection() noexcept {
  fault_region_ = kNoFault;
  fault_byte_ = kNoFault;
}

}  // namespace fips
}  // namespace pqfw
