#ifndef PQFW_BOOT_MEASURED_BOOT_HPP
#define PQFW_BOOT_MEASURED_BOOT_HPP

// Measured boot log.
//
// Each stage extends the log with the digest of the code/data it is about to
// execute. The final digest is the hash of the concatenated per-stage digests.
// The log is fixed-capacity and sealed before handoff, so a later stage cannot
// rewrite earlier measurements.

#include <array>

#include "pqfw/boot/image_verifier.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace boot {

struct Measurement {
  u32 stage;
  u32 length;
  std::array<u8, pqfw::kHashBytes> digest;
};

class MeasurementLog {
 public:
  static constexpr usize kMaxStages = pqfw::kMaxMeasurements;

  constexpr MeasurementLog() noexcept : entries_{}, count_(0U), sealed_(false) {}

  // Stage numbers must strictly increase; a shorter or equal stage is a
  // policy error, not a silent overwrite.
  [[nodiscard]] Result<void> extend(u32 stage, ConstByteSpan data,
                                    IHashProvider& hash) noexcept;

  [[nodiscard]] Result<void> final_digest(IHashProvider& hash,
                                         ByteSpan out) const noexcept;

  [[nodiscard]] Result<void> seal() noexcept {
    sealed_ = true;
    return {};
  }

  [[nodiscard]] usize count() const noexcept { return count_; }
  [[nodiscard]] bool sealed() const noexcept { return sealed_; }
  [[nodiscard]] const Measurement& at(usize index) const noexcept;

 private:
  std::array<Measurement, kMaxStages> entries_;
  usize count_;
  bool sealed_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_MEASURED_BOOT_HPP
