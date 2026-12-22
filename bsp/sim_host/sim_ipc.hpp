#ifndef PQFW_BSP_SIM_HOST_SIM_IPC_HPP
#define PQFW_BSP_SIM_HOST_SIM_IPC_HPP

// Bounded word FIFOs for the three IpcChannel values.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_ipc.hpp"

namespace pqfw {
namespace bsp {

class SimIpc final : public hal::IIpc {
 public:
  static constexpr usize kChannels = 3U;
  static constexpr usize kDepth = 16U;

  SimIpc() noexcept : storage_{}, counts_{} {}

  [[nodiscard]] Result<void> send(hal::IpcChannel channel, u32 word) noexcept override {
    const usize index = channel_index(channel);
    if (index >= kChannels) {
      return Error::kInvalidArgument;
    }
    if (counts_[index] >= kDepth) {
      return Error::kBusy;
    }
    storage_[index][counts_[index]] = word;
    ++counts_[index];
    return {};
  }

  [[nodiscard]] Result<u32> receive(hal::IpcChannel channel) noexcept override {
    const usize index = channel_index(channel);
    if (index >= kChannels) {
      return Error::kInvalidArgument;
    }
    if (counts_[index] == 0U) {
      return Error::kBusy;
    }
    const u32 word = storage_[index][0];
    for (usize slot = 1U; slot < counts_[index]; ++slot) {
      storage_[index][slot - 1U] = storage_[index][slot];
    }
    --counts_[index];
    return word;
  }

  [[nodiscard]] u32 pending(hal::IpcChannel channel) const noexcept override {
    const usize index = channel_index(channel);
    return index < kChannels ? static_cast<u32>(counts_[index]) : 0U;
  }

 private:
  static constexpr usize channel_index(hal::IpcChannel channel) noexcept {
    return static_cast<usize>(channel);
  }

  std::array<std::array<u32, kDepth>, kChannels> storage_;
  std::array<usize, kChannels> counts_;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_SIM_HOST_SIM_IPC_HPP
