// Polled 16550 UART driver for qemu-system-riscv32 `virt`.
//
// All register accesses go through bsp/common/reg_accessor.hpp, the single
// sanctioned integer-to-pointer conversion (DEV-MMIO-001). Registers are one
// byte apart on this machine, hence Reg8.

#include "uart16550.hpp"

#include "common/reg_accessor.hpp"

namespace pqfw {
namespace bsp {

namespace {

// 16550 register offsets from the UART base.
constexpr uptr kData = 0U;     // RBR/THR, DLL when DLAB=1
constexpr uptr kInterrupt = 1U;  // IER, DLM when DLAB=1
constexpr uptr kFifo = 2U;       // IIR read / FCR write
constexpr uptr kLineControl = 3U;
constexpr uptr kModemControl = 4U;
constexpr uptr kLineStatus = 5U;

constexpr u32 kLcr8N1 = 0x03U;      // 8 data bits, no parity, 1 stop bit
constexpr u32 kLcrDivisorLatch = 0x80U;
constexpr u32 kFcrEnableClear = 0x07U;  // enable and reset TX/RX FIFOs
constexpr u32 kMcrDtrRts = 0x03U;
constexpr u32 kLsrDataReady = 0x01U;
constexpr u32 kLsrTxHoldingEmpty = 0x20U;
constexpr u32 kLsrTransmitterEmpty = 0x40U;

using Data = Reg8<Uart16550::kBaseAddress + kData>;
using DivisorLatchLow = Reg8<Uart16550::kBaseAddress + kData>;
using InterruptEnable = Reg8<Uart16550::kBaseAddress + kInterrupt>;
using DivisorLatchHigh = Reg8<Uart16550::kBaseAddress + kInterrupt>;
using FifoControl = Reg8<Uart16550::kBaseAddress + kFifo>;
using LineControl = Reg8<Uart16550::kBaseAddress + kLineControl>;
using ModemControl = Reg8<Uart16550::kBaseAddress + kModemControl>;
using LineStatus = Reg8<Uart16550::kBaseAddress + kLineStatus>;

constexpr u32 kDivisor = Uart16550::kClockHz / (16U * Uart16550::kBaud);

static_assert(kDivisor > 0U && kDivisor <= 0xFFFFU,
              "UART divisor must fit the 16-bit divisor latch");

}  // namespace

void Uart16550::initialize() noexcept {
  InterruptEnable::write(0x00U);  // polled: no UART interrupts
  LineControl::write(static_cast<u8>(kLcrDivisorLatch));
  DivisorLatchLow::write(static_cast<u8>(kDivisor & 0xFFU));
  DivisorLatchHigh::write(static_cast<u8>((kDivisor >> 8U) & 0xFFU));
  LineControl::write(static_cast<u8>(kLcr8N1));
  FifoControl::write(static_cast<u8>(kFcrEnableClear));
  ModemControl::write(static_cast<u8>(kMcrDtrRts));
}

void Uart16550::put(char value) noexcept {
  while ((LineStatus::read() & kLsrTxHoldingEmpty) == 0U) {
  }
  Data::write(static_cast<u8>(value));
}

void Uart16550::write(const char* text) noexcept {
  while (*text != '\0') {
    put(*text);
    ++text;
  }
}

void Uart16550::write_bytes(const u8* data, usize length) noexcept {
  for (usize index = 0U; index < length; ++index) {
    put(static_cast<char>(data[index]));
  }
}

void Uart16550::drain() noexcept {
  while ((LineStatus::read() & kLsrTransmitterEmpty) == 0U) {
  }
}

bool Uart16550::read(u8& out) noexcept {
  if ((LineStatus::read() & kLsrDataReady) == 0U) {
    return false;
  }
  out = static_cast<u8>(Data::read());
  return true;
}

void Uart16550::write_hex(u32 value) noexcept {
  constexpr char kDigits[] = "0123456789abcdef";
  write("0x");
  for (u32 shift = 28U;; shift -= 4U) {
    put(kDigits[(value >> shift) & 0xFU]);
    if (shift == 0U) {
      break;
    }
  }
}

}  // namespace bsp
}  // namespace pqfw
