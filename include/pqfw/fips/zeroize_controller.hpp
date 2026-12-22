#ifndef PQFW_FIPS_ZEROIZE_CONTROLLER_HPP
#define PQFW_FIPS_ZEROIZE_CONTROLLER_HPP

// Bounded zeroization walk over a fixed table of secret regions.
//
// Each byte is written 0xAA -> 0x55 -> 0x00 through a volatile pointer and then
// read back. A region that does not read back as zero makes the whole walk
// fail closed: the controller stays un-zeroized and reports kZeroizeFailed.

#include <array>
#include <cstddef>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace fips {

struct ZeroizeRegion {
  uptr address;
  usize length;
  u32 id;
};

class ZeroizeController {
 public:
  static constexpr usize kNoFault = static_cast<usize>(-1);

  constexpr ZeroizeController() noexcept
      : regions_{}, count_(0U), zeroized_(false), failed_(false),
        fault_region_(kNoFault), fault_byte_(kNoFault) {}

  ZeroizeController(const ZeroizeController&) = delete;
  ZeroizeController& operator=(const ZeroizeController&) = delete;
  ZeroizeController(ZeroizeController&&) = delete;
  ZeroizeController& operator=(ZeroizeController&&) = delete;
  ~ZeroizeController() = default;

  [[nodiscard]] Result<void> add_region(void* address, usize length,
                                       u32 id) noexcept;

  // Walks every registered region in registration order. Idempotent: a
  // second call re-zeroizes and re-verifies.
  [[nodiscard]] Result<void> zeroize_all() noexcept;

  [[nodiscard]] bool is_zeroized() const noexcept { return zeroized_; }
  [[nodiscard]] usize region_count() const noexcept { return count_; }
  [[nodiscard]] const ZeroizeRegion& region(usize index) const noexcept {
    return regions_[index];
  }

  // Fault injection for tests: pretends the byte at (region, byte) reads back
  // non-zero after the walk. Never enabled in production builds.
  void inject_verification_failure(usize region_index,
                                   usize byte_index) noexcept;
  void clear_injection() noexcept;

 private:
  [[nodiscard]] bool verify_region(usize region_index) const noexcept;

  std::array<ZeroizeRegion, kMaxZeroizeRegions> regions_;
  usize count_;
  bool zeroized_;
  bool failed_;
  usize fault_region_;
  usize fault_byte_;
};

}  // namespace fips
}  // namespace pqfw

#endif  // PQFW_FIPS_ZEROIZE_CONTROLLER_HPP
