#ifndef PQFW_HAL_I_PUF_HPP
#define PQFW_HAL_I_PUF_HPP

// Physical-unclonable-function contract.
//
// The platform supplies the PUF; PQFoundry owns enrollment in production.
// Firmware only reproduces a root secret from helper data and never exposes
// raw response bits. `PufConfig` carries the measured parameters (R attempts
// per boot, B consecutive failed boots before the one-way OTP fallback, the
// reconstruction-failure threshold and the simulated error rate). It has no
// default member values on purpose: a platform must supply measured numbers,
// never inherit a convenient default.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

struct PufConfig {
  u32 attempts_per_boot;       // R
  u32 consecutive_fail_boots;   // B
  u32 max_corrected_bits;      // reconstruction-failure threshold
  u32 noise_per_mille;         // simulated bit-error rate (model input)
};

class IPuf {
 public:
  IPuf() = default;
  IPuf(const IPuf&) = delete;
  IPuf& operator=(const IPuf&) = delete;
  IPuf(IPuf&&) = delete;
  IPuf& operator=(IPuf&&) = delete;

  [[nodiscard]] virtual Result<void> configure(const PufConfig& config) noexcept = 0;

  // Enrolls a new root secret and writes its helper data. Refused when the
  // PUF is already enrolled (helper data is one-way state).
  [[nodiscard]] virtual Result<u32> enroll(ByteSpan helper_out) noexcept = 0;

  // Reconstructs the root secret from helper data, retrying at most R times.
  [[nodiscard]] virtual Result<void> reproduce(ConstByteSpan helper,
                                              ByteSpan secret_out) noexcept = 0;

  [[nodiscard]] virtual bool enrolled() const noexcept = 0;
  // Latches after B consecutive failed boots: the caller must switch to the
  // one-way OTP root fallback.
  [[nodiscard]] virtual bool fallback_required() const noexcept = 0;
  [[nodiscard]] virtual u32 failed_boots() const noexcept = 0;
  // Starts a new boot attempt sequence (resets the per-boot retry counter).
  virtual void begin_boot() noexcept = 0;

 protected:
  ~IPuf() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_PUF_HPP
