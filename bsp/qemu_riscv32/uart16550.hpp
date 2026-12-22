#ifndef PQFW_BSP_QEMU_RISCV32_UART16550_HPP
#define PQFW_BSP_QEMU_RISCV32_UART16550_HPP

// Minimal polled 16550-compatible UART for qemu-system-riscv32 `virt`.
//
// Diagnostic console only: 8N1, no interrupts, no DMA, no input path. It is
// used for the boot banner and boot diagnostics, not for a protocol.

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace bsp {

class Uart16550 final {
 public:
  // qemu `virt` memory map: UART0 is the first 16550 at 0x1000_0000.
  static constexpr uptr kBaseAddress = 0x10000000U;
  // Reference clock of a standard 16550 crystal; qemu's chardev ignores the
  // divisor for output, but the programmed value is correct for real 16550
  // silicon at 115200 baud.
  static constexpr u32 kClockHz = 3686400U;
  static constexpr u32 kBaud = 115200U;

  Uart16550() = default;

  void initialize() noexcept;
  void write(const char* text) noexcept;
  void write_hex(u32 value) noexcept;

 private:
  void put(char value) noexcept;
};

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_BSP_QEMU_RISCV32_UART16550_HPP
