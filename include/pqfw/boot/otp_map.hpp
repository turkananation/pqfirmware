#ifndef PQFW_BOOT_OTP_MAP_HPP
#define PQFW_BOOT_OTP_MAP_HPP

// The one OTP map. Every OTP consumer takes a region from here instead of a
// raw word base, so two owners cannot silently collide.
//
// Layout inside a 512-word (2048-byte) window:
//   words   0..127  root/helper data (PUF helper or OTP fallback root), 512 B
//   words 128..255  eight domain-floor entries, 16 words (64 B) each
//   words 256..511  reserved pool, 1024 B
//                   word 256: claim bitmap  (bit N = region N claimed)
//                   word 257: enable bitmap (bit N = region N enabled,
//                             bit 31 = provisioning complete)
//                   words 258..511: pool payload (254 words)
//
// Region bits: 0 root/helper, 1..8 domain floors, 9 reserved pool.
//
// OTP is one-way: a claim or enable is a bit burn, a write is a bitwise OR.
// The map refuses to clear a bit and refuses a write to an unclaimed or
// disabled region.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_otp.hpp"

namespace pqfw {
namespace boot {

class OtpMap {
 public:
  static constexpr u32 kTotalWords = 512U;
  static constexpr u32 kRootHelperWords = 128U;
  static constexpr u32 kDomainEntries = 8U;
  static constexpr u32 kDomainFloorWords = 16U;
  static constexpr u32 kDomainFloorBase = 128U;
  static constexpr u32 kReservedBase = 256U;
  static constexpr u32 kReservedWords = 256U;
  static constexpr u32 kClaimWord = kReservedBase;
  static constexpr u32 kEnableWord = kReservedBase + 1U;
  static constexpr u32 kPoolPayloadBase = kReservedBase + 2U;
  static constexpr u32 kPoolPayloadWords = kReservedWords - 2U;
  static constexpr u32 kProvisioningCompleteBit = 31U;

  enum class Region : u32 {
    kRootHelper = 0U,
    kDomain0 = 1U,
    kDomain1 = 2U,
    kDomain2 = 3U,
    kDomain3 = 4U,
    kDomain4 = 5U,
    kDomain5 = 6U,
    kDomain6 = 7U,
    kDomain7 = 8U,
    kReservedPool = 9U,
  };

  static constexpr u32 kRegionCount = 10U;

  [[nodiscard]] static constexpr Region domain_region(u32 domain) noexcept {
    return static_cast<Region>(1U + domain);
  }

  OtpMap(hal::IOtp& otp, u32 word_base) noexcept;

  OtpMap(const OtpMap&) = delete;
  OtpMap& operator=(const OtpMap&) = delete;
  OtpMap(OtpMap&&) = delete;
  OtpMap& operator=(OtpMap&&) = delete;
  ~OtpMap() = default;

  // Validates the backing OTP capacity and the fixed geometry.
  [[nodiscard]] Result<void> initialize() noexcept;

  // One-way ownership: the first claim burns the bit, a second is refused.
  [[nodiscard]] Result<void> claim(Region region) noexcept;
  [[nodiscard]] Result<void> enable(Region region) noexcept;
  [[nodiscard]] Result<bool> is_claimed(Region region) const noexcept;
  [[nodiscard]] Result<bool> is_enabled(Region region) const noexcept;

  [[nodiscard]] Result<u32> read(Region region, u32 index) const noexcept;
  // Bitwise-OR burn; requires the region to be enabled.
  [[nodiscard]] Result<void> write(Region region, u32 index, u32 value) noexcept;

  // The provisioning commit flag (enable bitmap bit 31).
  [[nodiscard]] Result<void> mark_provisioning_complete() noexcept;
  [[nodiscard]] Result<bool> provisioning_complete() const noexcept;

  [[nodiscard]] static constexpr u32 region_base(Region region) noexcept {
    if (region == Region::kRootHelper) {
      return 0U;
    }
    if (region == Region::kReservedPool) {
      return kPoolPayloadBase;
    }
    return kDomainFloorBase +
           (static_cast<u32>(region) - 1U) * kDomainFloorWords;
  }

  [[nodiscard]] static constexpr u32 region_words(Region region) noexcept {
    if (region == Region::kRootHelper) {
      return kRootHelperWords;
    }
    if (region == Region::kReservedPool) {
      return kPoolPayloadWords;
    }
    return kDomainFloorWords;
  }

 private:
  [[nodiscard]] Result<u32> read_word(u32 relative) const noexcept;
  [[nodiscard]] Result<void> burn_bit(u32 relative, u32 bit) noexcept;

  hal::IOtp& otp_;
  u32 word_base_;
  bool initialized_;
};

static_assert(OtpMap::kRootHelperWords + OtpMap::kDomainEntries *
                      OtpMap::kDomainFloorWords +
                  OtpMap::kReservedWords == OtpMap::kTotalWords,
              "OTP map must cover the whole window exactly once");

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_OTP_MAP_HPP
