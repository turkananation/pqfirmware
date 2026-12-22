#include "pqfw/boot/measured_boot.hpp"

namespace pqfw {
namespace boot {

Result<void> MeasurementLog::extend(u32 stage, ConstByteSpan data,
                                    IHashProvider& hash) noexcept {
  if (sealed_) {
    return Error::kInvalidState;
  }
  if (count_ >= kMaxStages) {
    return Error::kOutOfRange;
  }
  if (count_ != 0U && stage <= entries_[count_ - 1U].stage) {
    return Error::kInvalidArgument;
  }
  Measurement measurement{};
  measurement.stage = stage;
  measurement.length = static_cast<u32>(data.size());
  const Result<void> hashed = hash.hash32(
      data, ByteSpan(measurement.digest.data(), measurement.digest.size()));
  if (hashed.is_err()) {
    return hashed.error();
  }
  entries_[count_] = measurement;
  ++count_;
  return {};
}

Result<void> MeasurementLog::final_digest(IHashProvider& hash,
                                          ByteSpan out) const noexcept {
  if (out.size() < pqfw::kHashBytes) {
    return Error::kInvalidLength;
  }
  // Fixed worst-case buffer: kMaxStages * kHashBytes. No heap, no VLA.
  std::array<u8, kMaxStages * pqfw::kHashBytes> joined{};
  const usize joined_length = count_ * pqfw::kHashBytes;
  for (usize index = 0U; index < count_; ++index) {
    for (usize byte = 0U; byte < pqfw::kHashBytes; ++byte) {
      joined[(index * pqfw::kHashBytes) + byte] = entries_[index].digest[byte];
    }
  }
  return hash.hash32(ConstByteSpan(joined.data(), joined_length), out);
}

const Measurement& MeasurementLog::at(usize index) const noexcept {
  if (index >= count_) {
    trap();
  }
  return entries_[index];
}

}  // namespace boot
}  // namespace pqfw
