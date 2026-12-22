#ifndef PQFW_HAL_I_NVM_HPP
#define PQFW_HAL_I_NVM_HPP

// Non-volatile storage contract used by the LMS/XMSS state store.
//
// Writes are expected to be power-fail atomic at the record level; the state
// store still verifies every record by read-back because a torn write must be
// detected, not assumed away.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

class INvm {
 public:
  INvm() = default;
  INvm(const INvm&) = delete;
  INvm& operator=(const INvm&) = delete;
  INvm(INvm&&) = delete;
  INvm& operator=(INvm&&) = delete;

  [[nodiscard]] virtual Result<void> read(u32 offset, ByteSpan out) const noexcept = 0;
  [[nodiscard]] virtual Result<void> write(u32 offset, ConstByteSpan in) noexcept = 0;
  [[nodiscard]] virtual Result<void> erase(u32 offset, u32 length) noexcept = 0;
  // Flushes and verifies a committed write; returns kIntegrityFailed when the
  // read-back does not match.
  [[nodiscard]] virtual Result<void> sync() noexcept = 0;
  [[nodiscard]] virtual u32 capacity_bytes() const noexcept = 0;

 protected:
  ~INvm() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_NVM_HPP
