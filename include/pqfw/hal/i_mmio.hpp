#ifndef PQFW_HAL_I_MMIO_HPP
#define PQFW_HAL_I_MMIO_HPP

// Memory-mapped I/O contract. Target drivers implement it; upper layers only
// see this interface. Offsets are byte offsets inside the target window and
// every implementation must bounds- and alignment-check them.

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

class IMmio {
 public:
  IMmio() = default;
  IMmio(const IMmio&) = delete;
  IMmio& operator=(const IMmio&) = delete;
  IMmio(IMmio&&) = delete;
  IMmio& operator=(IMmio&&) = delete;

  [[nodiscard]] virtual Result<u32> read32(u32 offset) const noexcept = 0;
  [[nodiscard]] virtual Result<void> write32(u32 offset, u32 value) noexcept = 0;
  [[nodiscard]] virtual Result<void> read_bytes(u32 offset,
                                               ByteSpan out) const noexcept = 0;
  [[nodiscard]] virtual Result<void> write_bytes(u32 offset,
                                                ConstByteSpan in) noexcept = 0;
  [[nodiscard]] virtual u32 window_bytes() const noexcept = 0;

 protected:
  // Non-virtual, protected: interfaces are never destroyed through a base
  // pointer, so no vtable slot is spent on a destructor.
  ~IMmio() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_MMIO_HPP
