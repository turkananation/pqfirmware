// Cortex-M3 boot main for qemu-system-arm `mps2-an385`.
//
// Runs the shared PQ self-exercise and application session, reporting through
// ARM semihosting. qemu is not the device: no timing/power/tamper behavior is
// exercised.

#include "common/linker_symbols.hpp"
#include "common/pqcore_shim_engine.hpp"
#include "common/pqcore_shim_support.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"
#include "semihosting.hpp"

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

constexpr pqfw::u8 kStackPaint = 0xA5U;

pqfw::uptr stack_pointer() noexcept {
  pqfw::uptr sp = 0U;
  __asm__ volatile("mov %0, sp" : "=r"(sp));
  return sp;
}

pqfw::uptr paint_stack() noexcept {
  const pqfw::uptr sp = stack_pointer();
  volatile pqfw::u8* cursor = reinterpret_cast<volatile pqfw::u8*>(_sstack);
  volatile pqfw::u8* const limit = reinterpret_cast<volatile pqfw::u8*>(sp);
  while (cursor < limit) {
    *cursor = kStackPaint;
    ++cursor;
  }
  return sp;
}

pqfw::u32 stack_used_bytes(const pqfw::uptr painted_from) noexcept {
  const volatile pqfw::u8* cursor = reinterpret_cast<const volatile pqfw::u8*>(_sstack);
  const volatile pqfw::u8* const limit = reinterpret_cast<const volatile pqfw::u8*>(painted_from);
  while (cursor < limit && *cursor == kStackPaint) {
    ++cursor;
  }
  const pqfw::uptr low = reinterpret_cast<pqfw::uptr>(cursor);
  const pqfw::uptr top = reinterpret_cast<pqfw::uptr>(_estack);
  return static_cast<pqfw::u32>(top - low);
}

void hex(pqfw::u32 value) {
  char buf[11];
  buf[0] = '0'; buf[1] = 'x';
  for (int i = 7; i >= 0; --i) {
    const pqfw::u32 nib = (value >> (static_cast<unsigned>(i) * 4U)) & 0xFU;
    buf[2 + (7 - i)] = static_cast<char>(nib < 10 ? ('0' + nib) : ('a' + (nib - 10)));
  }
  buf[10] = '\0';
  pqfw::bsp::semihost::write0(buf);
}


void log_line(void* /*ctx*/, const char* msg) noexcept {
  pqfw::bsp::semihost::write0("selftest: ");
  pqfw::bsp::semihost::write0(msg);
  pqfw::bsp::semihost::write0("\n");
}

}  // namespace

extern "C" int pqfw_boot_main() {
  const pqfw::uptr painted_from = paint_stack();
  pqfw::bsp::semihost::write0(
      "PQFirmware M1: Cortex-M3 on qemu-system-arm mps2-an385\n");
  pqfw::bsp::semihost::write0("console: ARM semihosting, no UART\n");

  if (!pqfw::bsp::shim_engine_available()) {
    pqfw::bsp::semihost::write0("selftest: FAIL (no pqcore shim)\n");
    return 1;
  }
  const auto& engine = pqfw::bsp::shim_engine_api();
  pqfw::bsp::QemuTestEntropy entropy;
  if (pqfw_app_entropy_check(&engine, &entropy) != 0) {
    pqfw::bsp::semihost::write0("entropy: FAIL (DRBG check)\n");
    return 1;
  }
  pqfw::bsp::semihost::write0("entropy: test source OK, DRBG operational: PASS\n");

#if defined(PQFW_STACK_MEASURE)
  pqfw::bsp::semihost::write0("measure: shim operation matrix\n");
  pqfw::bsp::run_shim_measurement(+[](void* /*ctx*/, const char* line) noexcept {
    pqfw::bsp::semihost::write0(line);
  }, nullptr);
  pqfw::bsp::semihost::write0("measure: DONE\n");
  return 0;
#endif

  PqfwSelfExerciseSummary summary{};
  static_cast<void>(pqfw_app_crypto_self_exercise(&engine, 0U, +log_line, nullptr, &summary));
  pqfw::bsp::semihost::write0("selftest: summary pass="); hex(summary.passed);
  pqfw::bsp::semihost::write0(" fail="); hex(summary.failed);
  pqfw::bsp::semihost::write0(" skip="); hex(summary.skipped);
  pqfw::bsp::semihost::write0("\n");
  if (summary.failed != 0U) {
    pqfw::bsp::semihost::write0("selftest: FAIL\n");
    return 1;
  }
  pqfw::bsp::semihost::write0("selftest: PASS\n");

  const int code = pqfw_app_main();
  if (code == 0) {
    pqfw::bsp::semihost::write0("boot: PASS\n");
  } else {
    pqfw::bsp::semihost::write0("boot: FAIL\n");
    return code;
  }
  pqfw::bsp::semihost::write0("stack high-water: ");
  hex(stack_used_bytes(painted_from));
  pqfw::bsp::semihost::write0(" of ");
  hex(static_cast<pqfw::u32>(pqfw::bsp::LinkerSymbols::stack_bytes()));
  pqfw::bsp::semihost::write0(" bytes\n");
  return 0;
}
