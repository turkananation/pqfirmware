#ifndef PQFW_HAL_I_IPC_HPP
#define PQFW_HAL_I_IPC_HPP

// Bounded inter-processor / mailbox channel contract.
//
// Every operation moves exactly one 32-bit word and never blocks
// indefinitely: a full or empty channel returns kBusy.

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace hal {

enum class IpcChannel : u8 {
  kHostToDevice = 0,
  kDeviceToHost = 1,
  kSecureCore = 2,
};

class IIpc {
 public:
  IIpc() = default;
  IIpc(const IIpc&) = delete;
  IIpc& operator=(const IIpc&) = delete;
  IIpc(IIpc&&) = delete;
  IIpc& operator=(IIpc&&) = delete;

  [[nodiscard]] virtual Result<void> send(IpcChannel channel, u32 word) noexcept = 0;
  [[nodiscard]] virtual Result<u32> receive(IpcChannel channel) noexcept = 0;
  [[nodiscard]] virtual u32 pending(IpcChannel channel) const noexcept = 0;

 protected:
  ~IIpc() = default;
};

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_I_IPC_HPP
