#include "common/pqcore_shim_support.hpp"

#include "pqfw/abi/pqcore_shim.h"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"

namespace {

// The firmware's existing entropy path on qemu: a deterministic test source,
// clearly not a TRNG. It is shared with the boot entropy check.
pqfw::bsp::QemuTestEntropy g_entropy;
pqfw::bsp::ShimReportFn g_report = nullptr;
void* g_report_ctx = nullptr;

void write_str(const char* s) {
  if (g_report == nullptr) return;
  g_report(g_report_ctx, s);
}

void write_hex(pqfw::u32 value) {
  char buf[11];
  buf[0] = '0'; buf[1] = 'x';
  for (int i = 7; i >= 0; --i) {
    const pqfw::u32 nib = (value >> (static_cast<unsigned>(i) * 4U)) & 0xFU;
    buf[2 + (7 - i)] = static_cast<char>(nib < 10 ? ('0' + nib) : ('a' + (nib - 10)));
  }
  buf[10] = '\0';
  write_str(buf);
}

extern "C" void pqfw_shim_report(const uint8_t* name, uint32_t name_len,
                                 uint32_t stack_bytes, int32_t status) {
  if (g_report == nullptr) return;
  write_str("stack op ");
  // name is not NUL-terminated; emit as a temp line by copying in chunks.
  char buf[96];
  pqfw::u32 n = name_len;
  if (n > (sizeof(buf) - 1U)) n = static_cast<pqfw::u32>(sizeof(buf) - 1U);
  for (pqfw::u32 i = 0; i < n; ++i) buf[i] = static_cast<char>(name[i]);
  buf[n] = '\0';
  write_str(buf);
  write_str(": ");
  write_hex(stack_bytes);
  write_str(" bytes status ");
  write_hex(static_cast<pqfw::u32>(status));
  write_str("\n");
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

void run_shim_measurement(ShimReportFn write, void* ctx) noexcept {
  g_report = write;
  g_report_ctx = ctx;
  pqfw_shim_measure_all(&pqfw_shim_report);
  g_report = nullptr;
  g_report_ctx = nullptr;
}

}  // namespace bsp
}  // namespace pqfw
