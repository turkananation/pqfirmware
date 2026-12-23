#ifndef PQFW_CORE_RESULT_HPP
#define PQFW_CORE_RESULT_HPP

// Explicit error propagation without exceptions.
//
// Result<T> is a bounded value-or-error type. It never allocates, never
// throws, and is [[nodiscard]], so a caller cannot silently drop a failure.

#include <cstdint>

#include "pqfw/core/types.hpp"

namespace pqfw {

// Internal firmware error vocabulary. The numeric values are deliberately
// NOT the pqcore or pqforge_hal ABI values; the abi/ layer owns the mapping
// in both directions so no layer renumbers a foreign ABI by accident.
enum class Error : std::uint32_t {
  kNone = 0,
  kInvalidArgument = 1,
  kInvalidLength = 2,
  kOutOfRange = 3,
  kOverflow = 4,
  kUnsupported = 5,
  kNotInitialized = 6,
  kInvalidState = 7,
  kSelfTestFailed = 8,
  kIntegrityFailed = 9,
  kEntropyFailure = 10,
  kAuthenticationFailed = 11,
  kInternal = 12,
  kCrcMismatch = 13,
  kReplay = 14,
  kRollback = 15,
  kPolicyDenied = 16,
  kTimeout = 17,
  kFaultLatched = 18,
  kZeroizeFailed = 19,
  kNotFound = 20,
  kBusy = 21,
};

constexpr const char* error_name(Error error) noexcept {
  switch (error) {
    case Error::kNone:
      return "none";
    case Error::kInvalidArgument:
      return "invalid-argument";
    case Error::kInvalidLength:
      return "invalid-length";
    case Error::kOutOfRange:
      return "out-of-range";
    case Error::kOverflow:
      return "overflow";
    case Error::kUnsupported:
      return "unsupported";
    case Error::kNotInitialized:
      return "not-initialized";
    case Error::kInvalidState:
      return "invalid-state";
    case Error::kSelfTestFailed:
      return "self-test-failed";
    case Error::kIntegrityFailed:
      return "integrity-failed";
    case Error::kEntropyFailure:
      return "entropy-failure";
    case Error::kAuthenticationFailed:
      return "authentication-failed";
    case Error::kInternal:
      return "internal";
    case Error::kCrcMismatch:
      return "crc-mismatch";
    case Error::kReplay:
      return "replay";
    case Error::kRollback:
      return "rollback";
    case Error::kPolicyDenied:
      return "policy-denied";
    case Error::kTimeout:
      return "timeout";
    case Error::kFaultLatched:
      return "fault-latched";
    case Error::kZeroizeFailed:
      return "zeroize-failed";
    case Error::kNotFound:
      return "not-found";
    case Error::kBusy:
      return "busy";
  }
  return "unknown";
}

template <typename T>
class [[nodiscard]] Result {
 public:
  constexpr Result(T value) noexcept
      : value_(static_cast<T&&>(value)), error_(Error::kNone), ok_(true) {}
  constexpr Result(Error error) noexcept : value_{}, error_(error), ok_(false) {}

  constexpr bool is_ok() const noexcept { return ok_; }
  constexpr bool is_err() const noexcept { return !ok_; }
  constexpr Error error() const noexcept { return error_; }

  // Precondition: is_ok(). A violation is a programming error and traps.
  constexpr T& value() noexcept {
    if (!ok_) {
      trap();
    }
    return value_;
  }

  constexpr const T& value() const noexcept {
    if (!ok_) {
      trap();
    }
    return value_;
  }

  constexpr T value_or(T fallback) const noexcept { return ok_ ? value_ : fallback; }

 private:
  T value_;
  Error error_;
  bool ok_;
};

template <>
class [[nodiscard]] Result<void> {
 public:
  constexpr Result() noexcept : error_(Error::kNone) {}
  constexpr Result(Error error) noexcept : error_(error) {}

  constexpr bool is_ok() const noexcept { return error_ == Error::kNone; }
  constexpr bool is_err() const noexcept { return error_ != Error::kNone; }
  constexpr Error error() const noexcept { return error_; }

 private:
  Error error_;
};

}  // namespace pqfw

#endif  // PQFW_CORE_RESULT_HPP
