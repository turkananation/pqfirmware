// RV64GC boot main for qemu-system-riscv64 `virt`.
//
// Bring-up order: UART banner, signed-image verification with the injected
// PQCore shim engine (LMS, HSS and ML-DSA-65, the same vectors as RV32), the
// entropy/DRBG check, then the shared application session. The return code is
// mapped by startup.cpp onto the SiFive test finisher: 0 is a pass, anything
// else is the pqfw Error value that failed.
//
// The 16550 UART driver is the one from bsp/qemu_riscv32 (same qemu `virt`
// UART0 at 0x1000_0000); only the banner differs.
//
// With -DPQFW_STACK_MEASURE (the `run-firmware-riscv64-measure` target) the
// free stack is painted 0xA5 before each measured call and scanned afterwards.
// The measurement image is linked with linker/qemu_riscv64_measure.ld: an
// instrumentation stack (512 KiB) above the declared 64 KiB budget so measurements
// can be taken without overflowing. The normal image is unchanged.

#include <array>

#include "common/linker_symbols.hpp"
#include "common/pqcore_shim_engine.hpp"
#include "common/pqcore_shim_support.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/hal/i_entropy.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"
#include "qemu_riscv32/signed_test_image.hpp"
#include "qemu_riscv32/signed_test_image_lms.hpp"
#include "qemu_riscv32/uart16550.hpp"

extern "C" int pqfw_app_main();
extern "C" int pqfw_app_entropy_check(const pqfw::abi::PqcoreEngineApi* api,
                                      pqfw::hal::IEntropy* source);
extern "C" int pqfw_app_verify_image(const pqfw::abi::PqcoreEngineApi* api,
                                    const pqfw::u8* image, pqfw::u32 image_len,
                                    const pqfw::u8* public_key,
                                    pqfw::u32 public_key_len,
                                    pqfw::u32 expected_sku_mask);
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
  __asm__ volatile("mv %0, sp" : "=r"(sp));
  return sp;
}

// Paints the unused stack below the current frame; the lowest modified byte
// afterwards gives the high-water mark. Same pattern as the RV32 boot.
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

pqfw::u32 stack_used_bytes(pqfw::uptr painted_from) noexcept {
  const volatile pqfw::u8* base =
      reinterpret_cast<const volatile pqfw::u8*>(_sstack);
  const volatile pqfw::u8* limit =
      reinterpret_cast<const volatile pqfw::u8*>(painted_from);
  for (const volatile pqfw::u8* cursor = base; cursor < limit; ++cursor) {
    if (*cursor != kStackPaint) {
      return static_cast<pqfw::u32>(_estack - cursor);
    }
  }
  return static_cast<pqfw::u32>(_estack - limit);
}

#if defined(PQFW_STACK_MEASURE)
pqfw::u32 g_stack_high_water = 0U;
pqfw::uptr g_painted_from = 0U;

void measure_begin() noexcept { g_painted_from = paint_stack(); }

void measure_end(pqfw::bsp::Uart16550& uart, const char* name) noexcept {
  const pqfw::u32 used = stack_used_bytes(g_painted_from);
  if (used > g_stack_high_water) {
    g_stack_high_water = used;
  }
  const pqfw::u32 base = static_cast<pqfw::u32>(
      reinterpret_cast<pqfw::uptr>(_estack) - g_painted_from);
  const pqfw::u32 operation = (used > base) ? (used - base) : 0U;
  uart.write("stack op ");
  uart.write(name);
  uart.write(": ");
  uart.write_hex(operation);
  uart.write(" bytes (depth ");
  uart.write_hex(used);
  uart.write(")\n");
}
#endif

}  // namespace

namespace {

int verify_image(const pqfw::abi::PqcoreEngineApi& api, const pqfw::u8* image,
                 pqfw::u32 image_len, const pqfw::u8* public_key,
                 pqfw::u32 public_key_len, pqfw::u32 sku) {
  return pqfw_app_verify_image(&api, image, image_len, public_key,
                               public_key_len, sku);
}

}  // namespace

extern "C" int pqfw_boot_main() {
  pqfw::bsp::Uart16550 uart;
  uart.initialize();
  uart.write("PQFirmware M1: RV64GC on qemu-system-riscv64 virt\n");
  uart.write("uart0: 16550 @ 0x10000000, test finisher @ 0x00100000\n");

  const pqfw::uptr painted_from = paint_stack();
#if defined(PQFW_STACK_MEASURE)
  g_painted_from = painted_from;
#endif

  const pqfw::abi::PqcoreEngineApi& engine = pqfw::bsp::shim_engine_api();

  // Secure boot with the shim engine: the same signed test images as RV32.
  uart.write("secure boot: SHA3-256 + LMS (RV64)\n");
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int lms_result = verify_image(
      engine, pqfw::bsp::kRv32LmsSignedImage.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32LmsSignedImage.size()),
      pqfw::bsp::kRv32LmsTestPublicKey.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32LmsTestPublicKey.size()),
      pqfw::bsp::kRv32LmsSignedImageSku);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "LMS verify");
#endif
  if (lms_result != 0) {
    uart.write("secure boot: FAIL (LMS) error=");
    uart.write_hex(static_cast<pqfw::u32>(lms_result));
    uart.write("\n");
    return lms_result;
  }
  uart.write("secure boot: PASS (SHA3-256 + LMS)\n");

#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int hss_result = verify_image(
      engine, pqfw::bsp::kRv32HssSignedImage.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32HssSignedImage.size()),
      pqfw::bsp::kRv32HssTestPublicKey.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32HssTestPublicKey.size()),
      pqfw::bsp::kRv32HssSignedImageSku);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "HSS verify");
#endif
  if (hss_result != 0) {
    uart.write("secure boot: FAIL (HSS) error=");
    uart.write_hex(static_cast<pqfw::u32>(hss_result));
    uart.write("\n");
    return hss_result;
  }
  uart.write("secure boot: PASS (SHA3-256 + HSS)\n");

#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int mldsa_result = verify_image(
      engine, pqfw::bsp::kRv32SignedImage.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32SignedImage.size()),
      pqfw::bsp::kRv32TestPublicKey.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32TestPublicKey.size()),
      pqfw::bsp::kRv32SignedImageSku);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "ML-DSA-65 verify");
#endif
  if (mldsa_result != 0) {
    uart.write("secure boot: FAIL (ML-DSA-65) error=");
    uart.write_hex(static_cast<pqfw::u32>(mldsa_result));
    uart.write("\n");
    return mldsa_result;
  }
  uart.write("secure boot: PASS (ML-DSA-65)\n");

  // Entropy bus driver + DRBG through the shim's module boundary.
  pqfw::bsp::QemuTestEntropy test_entropy;
  if (pqfw_app_entropy_check(&engine, &test_entropy) != 0) {
    uart.write("entropy: FAIL (DRBG check)\n");
    return 1;
  }
  uart.write("entropy: test source OK, DRBG operational: PASS\n");

#if defined(PQFW_STACK_MEASURE)
  // Measurement image: capture the per-operation stack matrix before the
  // slow self-exercise so the numbers are available even when the full
  // exercise is impractical under TCG. The self-exercise remains the
  // evidence path in the normal (non-measure) image.
  uart.write("measure: shim operation matrix\n");
  pqfw::bsp::run_shim_measurement(+[](void* ctx, const char* line) noexcept {
    static_cast<pqfw::bsp::Uart16550*>(ctx)->write(line);
  }, &uart);
  uart.write("measure: DONE\n");
  uart.drain();
  return 0;
#endif

  // Sequential crypto self-exercise (all ABI-exposed shim algos, one at a time).
  // Static scratch; zeroized between ops. Not a validation/certification claim.
  {
    auto log = [](void* ctx, const char* msg) noexcept {
      auto* u = static_cast<pqfw::bsp::Uart16550*>(ctx);
      u->write("selftest: ");
      u->write(msg);
      u->write("\n");
    };
    PqfwSelfExerciseSummary summary{};
    static_cast<void>(
        pqfw_app_crypto_self_exercise(&engine, 0U, +log, &uart, &summary));
    uart.write("selftest: summary pass=");
    uart.write_hex(summary.passed);
    uart.write(" fail=");
    uart.write_hex(summary.failed);
    uart.write(" skip=");
    uart.write_hex(summary.skipped);
    uart.write("\n");
    if (summary.failed != 0U) {
      uart.write("selftest: FAIL\n");
      return 1;
    }
    uart.write("selftest: PASS\n");
  }

  const int code = pqfw_app_main();
  if (code == 0) {
    uart.write("boot: PASS\n");
  } else {
    uart.write("boot: FAIL error=");
    uart.write_hex(static_cast<pqfw::u32>(code));
    uart.write("\n");
  }
  uart.write("stack high-water: ");
#if defined(PQFW_STACK_MEASURE)
  uart.write_hex(g_stack_high_water);
#else
  uart.write_hex(stack_used_bytes(painted_from));
#endif
  uart.write(" of ");
  uart.write_hex(static_cast<pqfw::u32>(pqfw::bsp::LinkerSymbols::stack_bytes()));
  uart.write(" bytes\n");
#if defined(PQFW_STACK_MEASURE)
  // Per-operation matrix after the whole-boot figure was printed (its
  // instrumentation repaints the stack for every operation).
  uart.write("measure: shim operation matrix\n");
  pqfw::bsp::run_shim_measurement(+[](void* ctx, const char* line) noexcept {
    static_cast<pqfw::bsp::Uart16550*>(ctx)->write(line);
  }, &uart);
#endif
  uart.drain();
  return code;
}
