#include "common/pqcore_shim_support.hpp"

#include "pqfw/abi/pqcore_shim.h"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"

namespace {

// The firmware's existing entropy path on qemu: a deterministic test source,
// clearly not a TRNG. It is shared with the boot entropy check.
pqfw::bsp::QemuTestEntropy g_entropy;
pqfw::bsp::Uart16550* g_report_uart = nullptr;

extern "C" void pqfw_shim_report(const uint8_t* name, uint32_t name_len,
                                 uint32_t stack_bytes, int32_t status) {
  if (g_report_uart == nullptr) {
    return;
  }
  g_report_uart->write("stack op ");
  g_report_uart->write_bytes(reinterpret_cast<const pqfw::u8*>(name),
                             name_len);
  g_report_uart->write(": ");
  g_report_uart->write_hex(stack_bytes);
  g_report_uart->write(" bytes status ");
  g_report_uart->write_hex(static_cast<pqfw::u32>(status));
  g_report_uart->write("\n");
}

}  // namespace

// Entropy contract implementation: see include/pqfw/abi/pqcore_shim.h.
extern "C" int pqfw_entropy_fill(uint8_t* out, uint32_t len) {
  if (out == nullptr && len != 0U) {
    return -1;
  }
  const pqfw::Result<void> filled = g_entropy.get_bytes(pqfw::ByteSpan(
      reinterpret_cast<pqfw::u8*>(out), static_cast<pqfw::usize>(len)));
  return filled.is_ok() ? 0 : -1;
}

namespace pqfw {
namespace bsp {

void run_shim_measurement(Uart16550& uart) noexcept {
  g_report_uart = &uart;
  pqfw_shim_measure_all(&pqfw_shim_report);
  g_report_uart = nullptr;
}

}  // namespace bsp
}  // namespace pqfw
