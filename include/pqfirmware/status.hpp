#ifndef PQFirmware_STATUS_HPP
#define PQFirmware_STATUS_HPP

#include <cstdint>

namespace pqfirmware {

// Native status values of the HAL C ABI (ABI 1). They are never renumbered
// and never translated by number across layers; this enum mirrors the HAL
// header so the simulation speaks the same values.
enum class Status : std::int32_t {
  kOk = 0,
  kInvalidArgument = -1,
  kInvalidState = -2,
  kLengthMismatch = -4,
  kOutOfRange = -5,
  kOverflow = -6,
  kUnsupported = -16,
  kInternal = -18,
};

[[nodiscard]] constexpr bool is_ok(Status status) noexcept { return status == Status::kOk; }

[[nodiscard]] constexpr const char* to_string(Status status) noexcept {
  switch (status) {
    case Status::kOk:
      return "ok";
    case Status::kInvalidArgument:
      return "invalid-argument";
    case Status::kInvalidState:
      return "invalid-state";
    case Status::kLengthMismatch:
      return "length-mismatch";
    case Status::kOutOfRange:
      return "out-of-range";
    case Status::kOverflow:
      return "overflow";
    case Status::kUnsupported:
      return "unsupported";
    case Status::kInternal:
      return "internal";
  }
  return "unknown";
}

}  // namespace pqfirmware

#endif  // PQFirmware_STATUS_HPP
