// RV32IMAC boot main for qemu-system-riscv32 `virt`.
//
// Bring-up order: UART banner, signed-image verification with the injected
// PQCore engine, a fail-closed negative check with an all-null engine table,
// then the shared application session. The return code is mapped by
// startup.cpp onto the SiFive test finisher: 0 is a pass, anything else is the
// pqfw Error value that failed.
//
// The RV32 secure boot supports LMS, HSS and ML-DSA-65: all fit the
// declared 64 KiB stack (ADR 0008). The shim measures ML-DSA-65 verify at
// 15,380 B on RV32 (15,704 B on RV64); the normal RV32 whole-boot high-water
// is 0xB314 = 45,844 B of 65,536 B. LMS/HSS stay as the hash-based
// alternatives and the image header selects the algorithm.
//
// This proves a real bare-metal RV32 secure-boot code path. qemu is not the
// device: no timing, power, tamper or accelerator behaviour is exercised.

#include <array>

#include "common/linker_symbols.hpp"
#include "common/pqcore_shim_support.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "qemu_riscv32/lms_test_signer.hpp"
#include "common/pqcore_shim_engine.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"
#include "qemu_riscv32/signed_test_image.hpp"
#include "qemu_riscv32/signed_test_image_lms.hpp"
#include "qemu_riscv32/traps.hpp"
#include "qemu_riscv32/uart16550.hpp"

extern "C" int pqfw_app_main();
// App-layer entropy policy check; the BSP supplies the raw source only.
extern "C" int pqfw_app_entropy_check(const pqfw::abi::PqcoreEngineApi* api,
                                      pqfw::hal::IEntropy* source);
extern "C" int pqfw_app_verify_image(const pqfw::abi::PqcoreEngineApi* api,
                                    const pqfw::u8* image, pqfw::u32 image_len,
                                    const pqfw::u8* public_key,
                                    pqfw::u32 public_key_len,
                                    pqfw::u32 expected_sku_mask);
// App-layer framed command session. The BSP owns the UART and the signer key;
// the app owns framing, dispatch and the quote policy. Signature of the sign
// hook: (context, message, message_len, signature_out, capacity) -> written
// or a negative error.
using TransportWriteFn = void (*)(void* context, const pqfw::u8* data,
                                  pqfw::u32 length) noexcept;
using TransportSignFn = pqfw::i32 (*)(void* context, const pqfw::u8* message,
                                     pqfw::u32 message_length,
                                     pqfw::u8* signature_out,
                                     pqfw::u32 signature_capacity) noexcept;
extern "C" int pqfw_app_transport_init(
    const pqfw::abi::PqcoreEngineApi* engine, pqfw::abi::PqcoreModule module,
    TransportWriteFn write, void* write_context, TransportSignFn sign,
    void* sign_context, const pqfw::u8* measured_image,
    pqfw::u32 measured_length, pqfw::u32 image_svn);
extern "C" void pqfw_app_transport_feed(const pqfw::u8* data,
                                       pqfw::u32 length);
extern "C" pqfw::u32 pqfw_app_transport_responses();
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

// Paints the unused stack below the current frame; after the boot work the
// lowest modified byte gives a high-water mark for the whole image.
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
  // The stack grows down, so the lowest touched byte is the high-water mark.
  // Scan upward from the bottom of the region: the first byte that is no
  // longer the paint pattern is that deepest touched byte.
  const volatile pqfw::u8* base = reinterpret_cast<const volatile pqfw::u8*>(_sstack);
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
// Per-operation stack high-water for the measurement image
// (-DPQFW_STACK_MEASURE, built by `make -f Makefile.pqfw
// run-firmware-riscv32-measure`). Before each measured call the free stack
// below the current frame is repainted; the scan afterwards reports how deep
// that call went. The running maximum keeps the whole-boot figure valid even
// though each repaint erases the previous operation's deepest byte.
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

pqfw::u32 measure_finish() noexcept {
  const pqfw::u32 used = stack_used_bytes(g_painted_from);
  if (used > g_stack_high_water) {
    g_stack_high_water = used;
  }
  return g_stack_high_water;
}
#endif

int verify_image(const pqfw::abi::PqcoreEngineApi& api, const pqfw::u8* image,
                 pqfw::u32 image_len, const pqfw::u8* public_key,
                 pqfw::u32 public_key_len, pqfw::u32 sku) {
  return pqfw_app_verify_image(&api, image, image_len, public_key,
                               public_key_len, sku);
}

int verify_lms_image(const pqfw::abi::PqcoreEngineApi& api) {
  return verify_image(api, pqfw::bsp::kRv32LmsSignedImage.data(),
                      static_cast<pqfw::u32>(pqfw::bsp::kRv32LmsSignedImage.size()),
                      pqfw::bsp::kRv32LmsTestPublicKey.data(),
                      static_cast<pqfw::u32>(
                          pqfw::bsp::kRv32LmsTestPublicKey.size()),
                      pqfw::bsp::kRv32LmsSignedImageSku);
}

int verify_hss_image(const pqfw::abi::PqcoreEngineApi& api) {
  return verify_image(api, pqfw::bsp::kRv32HssSignedImage.data(),
                      static_cast<pqfw::u32>(pqfw::bsp::kRv32HssSignedImage.size()),
                      pqfw::bsp::kRv32HssTestPublicKey.data(),
                      static_cast<pqfw::u32>(
                          pqfw::bsp::kRv32HssTestPublicKey.size()),
                      pqfw::bsp::kRv32HssSignedImageSku);
}

// ML-DSA-65 verify is stack-feasible on RV32: the shim measures 15,380 B
// (15,704 B on RV64), well inside the 64 KiB floor (whole boot 45,844 B).
int verify_mldsa_image(const pqfw::abi::PqcoreEngineApi& api) {
  return verify_image(api, pqfw::bsp::kRv32SignedImage.data(),
                      static_cast<pqfw::u32>(pqfw::bsp::kRv32SignedImage.size()),
                      pqfw::bsp::kRv32TestPublicKey.data(),
                      static_cast<pqfw::u32>(
                          pqfw::bsp::kRv32TestPublicKey.size()),
                      pqfw::bsp::kRv32SignedImageSku);
}

int verify_tampered_mldsa_image(const pqfw::abi::PqcoreEngineApi& api) {
  std::array<pqfw::u8, pqfw::bsp::kRv32SignedImage.size()> tampered =
      pqfw::bsp::kRv32SignedImage;
  tampered[pqfw::kImageHeaderBytes] ^= 0xFFU;
  return verify_image(api, tampered.data(),
                      static_cast<pqfw::u32>(tampered.size()),
                      pqfw::bsp::kRv32TestPublicKey.data(),
                      static_cast<pqfw::u32>(
                          pqfw::bsp::kRv32TestPublicKey.size()),
                      pqfw::bsp::kRv32SignedImageSku);
}

// A one-byte payload corruption must be rejected by the SHA3-256 comparison.
int verify_tampered_lms_image(const pqfw::abi::PqcoreEngineApi& api) {
  std::array<pqfw::u8, pqfw::bsp::kRv32LmsSignedImage.size()> tampered =
      pqfw::bsp::kRv32LmsSignedImage;
  tampered[pqfw::kImageHeaderBytes] ^= 0xFFU;
  return verify_image(api, tampered.data(),
                      static_cast<pqfw::u32>(tampered.size()),
                      pqfw::bsp::kRv32LmsTestPublicKey.data(),
                      static_cast<pqfw::u32>(
                          pqfw::bsp::kRv32LmsTestPublicKey.size()),
                      pqfw::bsp::kRv32LmsSignedImageSku);
}

// A one-byte signature corruption must be rejected by the LMS check itself.
int verify_bad_lms_signature(const pqfw::abi::PqcoreEngineApi& api) {
  std::array<pqfw::u8, pqfw::bsp::kRv32LmsSignedImage.size()> tampered =
      pqfw::bsp::kRv32LmsSignedImage;
  const pqfw::usize signed_bytes =
      pqfw::kImageHeaderBytes + 64U;  // header + payload
  tampered[signed_bytes + 8U] ^= 0xFFU;  // inside the detached signature
  return verify_image(api, tampered.data(),
                      static_cast<pqfw::u32>(tampered.size()),
                      pqfw::bsp::kRv32LmsTestPublicKey.data(),
                      static_cast<pqfw::u32>(
                          pqfw::bsp::kRv32LmsTestPublicKey.size()),
                      pqfw::bsp::kRv32LmsSignedImageSku);
}

// --- UART transport -------------------------------------------------------

pqfw::u8 g_lms_public_key[pqfw::bsp::kLmsTestPublicKeyBytes];
bool g_lms_public_key_ready = false;

const pqfw::u8* lms_public_key() noexcept {
  if (!g_lms_public_key_ready) {
    g_lms_public_key_ready =
        pqfw::bsp::lms_test_public_key(
            pqfw::ByteSpan(g_lms_public_key, sizeof(g_lms_public_key)))
            .is_ok();
  }
  return g_lms_public_key_ready ? g_lms_public_key : nullptr;
}

// Transport sign hook: sign the quote with the test LMS key, then verify it on
// target with the very same LMS verification path secure boot uses. A bad
// signature is reported as a failed command, never sent.
pqfw::i32 transport_lms_sign(void* context, const pqfw::u8* message,
                            pqfw::u32 message_length, pqfw::u8* signature_out,
                            pqfw::u32 signature_capacity) noexcept {
  const auto* api = static_cast<const pqfw::abi::PqcoreEngineApi*>(context);
  if (api == nullptr || api->lms_verify == nullptr) {
    return -1;
  }
  if (signature_capacity < pqfw::bsp::kLmsTestSignatureBytes) {
    return -1;
  }
  const pqfw::Result<pqfw::u32> signed_length = pqfw::bsp::lms_test_sign(
      pqfw::ConstByteSpan(message, message_length),
      pqfw::ByteSpan(signature_out, pqfw::bsp::kLmsTestSignatureBytes));
  if (signed_length.is_err()) {
    return -1;
  }
  const pqfw::u8* public_key = lms_public_key();
  if (public_key == nullptr) {
    return -1;
  }
  pqfw::abi::PqcoreServiceOutput service{};
  const pqfw::abi::PqcoreError error = api->lms_verify(
      0U,
      pqfw::abi::PqcoreConstBuffer{public_key,
                                   pqfw::bsp::kLmsTestPublicKeyBytes, 0U},
      pqfw::abi::PqcoreConstBuffer{message, message_length, 0U},
      pqfw::abi::PqcoreConstBuffer{signature_out, signed_length.value(), 0U},
      &service);
  if (error.code != pqfw::abi::kPqcoreOk) {
    return -2;
  }
  return static_cast<pqfw::i32>(signed_length.value());
}

void uart_transport_write(void* context, const pqfw::u8* data,
                          pqfw::u32 length) noexcept {
  static_cast<pqfw::bsp::Uart16550*>(context)->write_bytes(data, length);
}

// Pumps UART bytes into the command session until one response was written or
// the idle timeout expires. Returns the number of received bytes.
//
// The caller prints a "listening" marker first: bytes that arrive before the
// UART is initialized are discarded by the FIFO reset, so the host waits for
// the marker and only then sends the request.
pqfw::u32 pump_uart(pqfw::bsp::Uart16550& uart) noexcept {
  // 1 second of CLINT ticks at the 10 MHz qemu timebase: the host sends the
  // request right after the marker, so this only bounds an empty input.
  constexpr pqfw::u64 kIdleTimeoutTicks = 10'000'000U;
  const pqfw::u64 start = pqfw::bsp::time_ticks();
  pqfw::u32 received = 0U;
  while ((pqfw::bsp::time_ticks() - start) < kIdleTimeoutTicks) {
    pqfw::u8 buffer[64];
    pqfw::u32 available = 0U;
    while (available < sizeof(buffer) && uart.read(buffer[available])) {
      ++available;
    }
    if (available != 0U) {
      pqfw_app_transport_feed(buffer, available);
      received += available;
      if (pqfw_app_transport_responses() != 0U) {
        break;
      }
    }
  }
  return received;
}

}  // namespace

extern "C" int pqfw_boot_main() {
  pqfw::bsp::Uart16550 uart;
  uart.initialize();
  uart.write("PQFirmware M1: RV32IMAC on qemu-system-riscv32 virt\n");
  uart.write("uart0: 16550 @ 0x10000000, test finisher @ 0x00100000\n");
  const pqfw::uptr painted_from = paint_stack();
#if defined(PQFW_STACK_MEASURE)
  g_painted_from = painted_from;
#endif

  const pqfw::abi::PqcoreEngineApi& engine = pqfw::bsp::shim_engine_api();

#if defined(PQFW_STACK_MEASURE)
  // Standalone hash measurement: SHA3-256 is the hash bound into this image.
  {
    std::array<pqfw::u8, pqfw::kHashBytes> digest{};
    pqfw::abi::PqcoreServiceOutput service{};
    bool hash_ok = false;
    measure_begin();
    if (engine.module_sha3_256 != nullptr) {
      hash_ok = engine.module_sha3_256(
                    0U, pqfw::bsp::kRv32LmsSignedImage.data(), 64U,
                    digest.data(), &service)
                    .code == pqfw::abi::kPqcoreOk;
    }
    measure_end(uart, "SHA3-256 (64 B)");
    if (!hash_ok) {
      uart.write("stack op SHA3-256: FAIL\n");
      return 1;
    }
  }
#endif

  // RV32 secure boot: SHA3-256 payload hash + LMS signature. LMS verification
  // is hash-based and stays far below the declared stack. ML-DSA-65
  // is verified further below now that PQCore's stack reduction makes it fit.
  uart.write("secure boot: SHA3-256 + LMS (RV32 stack budget)\n");
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int lms_result = verify_lms_image(engine);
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

  // The HSS multi-level path is bound too and verifies its own signed image.
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int hss_result = verify_hss_image(engine);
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

  // ML-DSA-65 on RV32. PQCore's stack reduction makes it fit; it remains the
  // larger-platform signature but is no longer unavailable here.
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int mldsa_result = verify_mldsa_image(engine);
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
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int mldsa_tampered = verify_tampered_mldsa_image(engine);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "ML-DSA-65 verify (tampered)");
#endif
  if (mldsa_tampered == 0) {
    uart.write("secure boot ML-DSA tamper check: FAIL (corrupt image accepted)\n");
    return 1;
  }
  uart.write("secure boot ML-DSA tamper check: PASS (rejected)\n");

  // Negative: a corrupted payload never verifies.
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int tampered = verify_tampered_lms_image(engine);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "LMS verify (tampered payload)");
#endif
  if (tampered == 0) {
    uart.write("secure boot tamper check: FAIL (corrupt image accepted)\n");
    return 1;
  }
  uart.write("secure boot tamper check: PASS (rejected)\n");

  // Negative: a corrupted signature is rejected by LMS, not accepted.
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int bad_signature = verify_bad_lms_signature(engine);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "LMS verify (bad signature)");
#endif
  if (bad_signature == 0) {
    uart.write("secure boot signature check: FAIL (bad signature accepted)\n");
    return 1;
  }
  uart.write("secure boot signature check: PASS (rejected)\n");

  // Fail-closed: an all-null engine table must refuse, never accept.
  const pqfw::abi::PqcoreEngineApi null_engine{};
#if defined(PQFW_STACK_MEASURE)
  measure_begin();
#endif
  const int null_result = verify_lms_image(null_engine);
#if defined(PQFW_STACK_MEASURE)
  measure_end(uart, "LMS verify (null engine)");
#endif
  if (null_result == 0) {
    uart.write("secure boot fail-closed: FAIL (null engine accepted)\n");
    return 1;
  }
  uart.write("secure boot fail-closed: PASS (null engine refused)\n");

#if defined(PQFW_STACK_MEASURE)
  // Measurement image: capture per-operation stack matrix before
  // transport/self-exercise so numbers are available under TCG.
  {
    pqfw::bsp::QemuTestEntropy test_entropy;
    if (pqfw_app_entropy_check(&engine, &test_entropy) != 0) {
      uart.write("entropy: FAIL (DRBG check)\n");
      return 1;
    }
    uart.write("entropy: test source OK, DRBG operational: PASS\n");
    uart.write("measure: shim operation matrix\n");
    pqfw::bsp::run_shim_measurement(+[](void* ctx, const char* line) noexcept {
      static_cast<pqfw::bsp::Uart16550*>(ctx)->write(line);
    }, &uart);
    uart.write("measure: DONE\n");
    uart.drain();
    return 0;
  }
#endif

  // Framed UART command transport driven through the command router. The
  // signer is the test LMS key; every quote signature is verified on target
  // before it is sent. With no stdin input the pump ends at its idle timeout.
  const int transport = pqfw_app_transport_init(
      &engine, 0U, &uart_transport_write, &uart, &transport_lms_sign,
      const_cast<pqfw::abi::PqcoreEngineApi*>(&engine),
      pqfw::bsp::kRv32LmsSignedImage.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32LmsSignedImage.size()),
      pqfw::bsp::kRv32LmsSignedImageSvn);
  if (transport != 0) {
    uart.write("transport: FAIL (init) error=");
    uart.write_hex(static_cast<pqfw::u32>(transport));
    uart.write("\n");
    return 1;
  }
  uart.write("transport: listening\n");
  uart.drain();
  const pqfw::u32 received = pump_uart(uart);
  if (received == 0U) {
    uart.write("transport: no external input (idle timeout)\n");
  } else if (pqfw_app_transport_responses() == 0U) {
    uart.write("transport: FAIL (framed request unanswered) rx=");
    uart.write_hex(received);
    uart.write("\n");
    return 1;
  } else {
    uart.write("transport: PASS (framed request answered) rx=");
    uart.write_hex(received);
    uart.write("\n");
  }

  // Entropy bus driver + DRBG through the shim's module boundary. The
  // firmware supplies the entropy callback (pqfw_entropy_fill) and the shim
  // never invents randomness: a failing source must latch.
  pqfw::bsp::QemuTestEntropy test_entropy;
  if (pqfw_app_entropy_check(&engine, &test_entropy) != 0) {
    uart.write("entropy: FAIL (DRBG check)\n");
    return 1;
  }
  uart.write("entropy: test source OK, DRBG operational: PASS\n");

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

  // Trap vector, timer interrupt, windowed watchdog and fault routing.
  if (!pqfw::bsp::run_trap_self_test(uart)) {
    return 1;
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
  uart.write_hex(measure_finish());
#else
  uart.write_hex(stack_used_bytes(painted_from));
#endif
  uart.write(" of ");
  uart.write_hex(static_cast<pqfw::u32>(pqfw::bsp::LinkerSymbols::stack_bytes()));
  uart.write(" bytes\n");
#if defined(PQFW_STACK_MEASURE)
  // Per-operation matrix. It runs after the whole-boot figure was printed:
  // its instrumentation paints the stack for each operation and is not part
  // of the boot's own high-water mark.
  uart.write("measure: shim operation matrix\n");
  pqfw::bsp::run_shim_measurement(+[](void* ctx, const char* line) noexcept {
    static_cast<pqfw::bsp::Uart16550*>(ctx)->write(line);
  }, &uart);
#endif
  // The finisher write in _start powers qemu off immediately: make sure the
  // UART has actually shifted out everything before returning.
  uart.drain();
  return code;
}
