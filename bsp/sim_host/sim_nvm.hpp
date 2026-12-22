#ifndef PQFW_BSP_SIM_HOST_SIM_NVM_HPP
#define PQFW_BSP_SIM_HOST_SIM_NVM_HPP

// Byte-addressable non-volatile storage for the host simulation.
// Erased bytes read 0xFF; writes overwrite. sync() is a no-op because the
// backing store is process memory. The torn-write and bit-flip hooks exist for
// the LMS state-store fault tests.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_nvm.hpp"

namespace pqfw {
namespace bsp {

class SimNvm final : public hal::INvm {
 public:
  static constexpr u32 kCapacity = 8192U;

  SimNvm() noexcept : bytes_{}, dirty_(false) {
    for (usize index = 0U; index < bytes_.size(); ++index) {
      bytes_[index] = 0xFFU;
    }
  }

  [[nodiscard]] Result<void> read(u32 offset, ByteSpan out) const noexcept override {
    if (offset > kCapacity || out.size() > kCapacity - offset) {
      return Error::kOutOfRange;
    }
    for (usize index = 0U; index < out.size(); ++index) {
      out[index] = bytes_[offset + index];
    }
    return {};
  }

  [[nodiscard]] Result<void> write(u32 offset, ConstByteSpan in) noexcept override {
    if (offset > kCapacity || in.size() > kCapacity - offset) {
      return Error::kOutOfRange;
    }
    for (usize index = 0U; index < in.size(); ++index) {
      bytes_[offset + index] = in[index];
    }
    dirty_ = true;
    return {};
  }

  [[nodiscard]] Result<void> erase(u32 offset, u32 length) noexcept override {
    if (offset > kCapacity || length > kCapacity - offset) {
      return Error::kOutOfRange;
    }
    for (u32 index = 0U; index < length; ++index) {
      bytes_[offset + index] = 0xFFU;
    }
    dirty_ = true;
    return {};
  }

  [[nodiscard]] Result<void> sync() noexcept override {
    dirty_ = false;
    return {};
  }

  [[nodiscard]] u32 capacity_bytes() const noexcept override { return kCapacity; }

  // Test controls.
  void inject_bit_flip(u32 offset) noexcept {
    if (offset < kCapacity) {
      bytes_[offset] ^= 0xFFU;
    }
  }
  void inject_torn_write(u32 offset, u8 value) noexcept {
    if (offset < kCapacity) {
      bytes_[offset] = value;
    }
  }

 private:
  std::array<u8, kCapacity> bytes_;
  bool dirty_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_NVM_HPP
