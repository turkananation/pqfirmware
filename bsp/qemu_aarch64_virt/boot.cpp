#include "common/linker_symbols.hpp"
#include "common/pqcore_shim_engine.hpp"
#include "common/pqcore_shim_support.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"

extern "C" int pqfw_app_main();
extern "C" int pqfw_app_entropy_check(const pqfw::abi::PqcoreEngineApi* api,
                                      pqfw::hal::IEntropy* source);
using SelfExerciseLogFn = void (*)(void* ctx, const char* msg) noexcept;
struct PqfwSelfExerciseSummary {
  pqfw::u32 passed;
  pqfw::u32 failed;
  pqfw::u32 skipped;
  pqfw::i32 first_error;
};
extern "C" int pqfw_app_crypto_self_exercise(
    const pqfw::abi::PqcoreEngineApi* api, pqfw::abi::PqcoreModule module,
    SelfExerciseLogFn log, void* log_ctx, PqfwSelfExerciseSummary* out) noexcept;

namespace {
constexpr pqfw::u32 kUartBase = 0x09000000U;
volatile pqfw::u32* const kUartDr = reinterpret_cast<volatile pqfw::u32*>(kUartBase);
volatile pqfw::u32* const kUartFr = reinterpret_cast<volatile pqfw::u32*>(kUartBase + 0x18U);
void putc(char c) { while ((*kUartFr & (1U << 5)) != 0U) {} *kUartDr = static_cast<pqfw::u32>(static_cast<unsigned char>(c)); }
void write0(const char* s) { while (*s) { if (*s == '\n') putc('\r'); putc(*s++); } }
void hex(pqfw::u32 value) {
  char buf[11]; buf[0]='0'; buf[1]='x';
  for (int i=7;i>=0;--i){ const pqfw::u32 nib=(value>>(static_cast<unsigned>(i)*4U))&0xFU; buf[2+(7-i)]=static_cast<char>(nib<10?('0'+nib):('a'+(nib-10))); }
  buf[10]='\0'; write0(buf);
}
constexpr pqfw::u8 kStackPaint = 0xA5U;
pqfw::uptr stack_pointer() noexcept { pqfw::uptr sp=0U; __asm__ volatile("mov %0, sp":"=r"(sp)); return sp; }
pqfw::uptr paint_stack() noexcept {
  const pqfw::uptr sp = stack_pointer();
  volatile pqfw::u8* c = reinterpret_cast<volatile pqfw::u8*>(_sstack);
  volatile pqfw::u8* const lim = reinterpret_cast<volatile pqfw::u8*>(sp);
  while (c < lim) { *c = kStackPaint; ++c; } return sp;
}
pqfw::u32 stack_used_bytes(pqfw::uptr painted_from) noexcept {
  const volatile pqfw::u8* c = reinterpret_cast<const volatile pqfw::u8*>(_sstack);
  const volatile pqfw::u8* const lim = reinterpret_cast<const volatile pqfw::u8*>(painted_from);
  while (c < lim && *c == kStackPaint) ++c;
  return static_cast<pqfw::u32>(reinterpret_cast<pqfw::uptr>(_estack) - reinterpret_cast<pqfw::uptr>(c));
}
void log_line(void*, const char* msg) noexcept { write0("selftest: "); write0(msg); write0("\n"); }
} // namespace

extern "C" int pqfw_boot_main() {
  const pqfw::uptr painted_from = paint_stack();
  write0("PQFirmware M1: AArch64 on qemu-system-aarch64 virt\n");
  if (!pqfw::bsp::shim_engine_available()) { write0("selftest: FAIL (no pqcore shim)\n"); return 1; }
  const auto& engine = pqfw::bsp::shim_engine_api();
  pqfw::bsp::QemuTestEntropy entropy;
  if (pqfw_app_entropy_check(&engine, &entropy) != 0) { write0("entropy: FAIL (DRBG check)\n"); return 1; }
  write0("entropy: test source OK, DRBG operational: PASS\n");

#if defined(PQFW_STACK_MEASURE)
  write0("measure: shim operation matrix\n");
  pqfw::bsp::run_shim_measurement(+[](void* /*ctx*/, const char* line) noexcept { write0(line); }, nullptr);
  write0("measure: DONE\n");
  return 0;
#endif

  PqfwSelfExerciseSummary summary{};
  static_cast<void>(pqfw_app_crypto_self_exercise(&engine, 0U, +log_line, nullptr, &summary));
  write0("selftest: summary pass="); hex(summary.passed); write0(" fail="); hex(summary.failed); write0(" skip="); hex(summary.skipped); write0("\n");
  if (summary.failed != 0U) { write0("selftest: FAIL\n"); return 1; }
  write0("selftest: PASS\n");
  const int code = pqfw_app_main();
  if (code == 0) write0("boot: PASS\n"); else { write0("boot: FAIL\n"); return code; }
  write0("stack high-water: "); hex(stack_used_bytes(painted_from)); write0(" of "); hex(static_cast<pqfw::u32>(pqfw::bsp::LinkerSymbols::stack_bytes())); write0(" bytes\n");
  return 0;
}
