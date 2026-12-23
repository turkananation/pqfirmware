// RV32IMAC boot main for qemu-system-riscv32 `virt`.
//
// Bring-up order: UART banner, signed-image verification with the injected
// PQCore engine, a fail-closed negative check with an all-null engine table,
// then the shared application session. The return code is mapped by
// startup.cpp onto the SiFive test finisher: 0 is a pass, anything else is the
// pqfw Error value that failed.
//
// This proves a real bare-metal RV32 secure-boot code path. qemu is not the
// device: no timing, power, tamper or accelerator behaviour is exercised.

#include <array>

#include "common/linker_symbols.hpp"
#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "qemu_riscv32/pqcore_rv32_engine.hpp"
#include "qemu_riscv32/qemu_test_entropy.hpp"
#include "qemu_riscv32/signed_test_image.hpp"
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

int verify_embedded_image(const pqfw::abi::PqcoreEngineApi& api) {
  return pqfw_app_verify_image(
      &api, pqfw::bsp::kRv32SignedImage.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32SignedImage.size()),
      pqfw::bsp::kRv32TestPublicKey.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32TestPublicKey.size()),
      pqfw::bsp::kRv32SignedImageSku);
}

// A one-byte payload corruption must be rejected by the SHA3-256 comparison.
int verify_tampered_image(const pqfw::abi::PqcoreEngineApi& api) {
  std::array<pqfw::u8, pqfw::bsp::kRv32SignedImage.size()> tampered =
      pqfw::bsp::kRv32SignedImage;
  tampered[pqfw::kImageHeaderBytes] ^= 0xFFU;
  return pqfw_app_verify_image(
      &api, tampered.data(), static_cast<pqfw::u32>(tampered.size()),
      pqfw::bsp::kRv32TestPublicKey.data(),
      static_cast<pqfw::u32>(pqfw::bsp::kRv32TestPublicKey.size()),
      pqfw::bsp::kRv32SignedImageSku);
}

}  // namespace

extern "C" int pqfw_boot_main() {
  pqfw::bsp::Uart16550 uart;
  uart.initialize();
  uart.write("PQFirmware M1: RV32IMAC on qemu-system-riscv32 virt\n");
  uart.write("uart0: 16550 @ 0x10000000, test finisher @ 0x00100000\n");
  const pqfw::uptr painted_from = paint_stack();

  const pqfw::abi::PqcoreEngineApi& engine = pqfw::bsp::rv32_engine_api();

  // The SHA3-256 image hash is verified at boot; the ML-DSA-65 step is
  // deliberately left unbound in this table. Measured evidence: full
  // ML-DSA-65 verification of this same image completes on RV32 only with a
  // 256 KiB stack (high-water 0x1D114 = 116 KiB), which exceeds the normative
  // 64 KiB stack budget. The signature is therefore verified on the host-sim
  // test suite, and this boot refuses to claim it.
  pqfw::abi::PqcoreEngineApi hash_only = engine;
  hash_only.mldsa65_verify = nullptr;

  uart.write("secure boot: SHA3-256 image hash\n");
  const int hash_result = verify_embedded_image(hash_only);
  if (hash_result == static_cast<int>(pqfw::Error::kNotInitialized)) {
    uart.write("secure boot: HASH PASS, ML-DSA-65 UNAVAILABLE (64 KiB stack)\n");
  } else {
    uart.write("secure boot: FAIL (hash) error=");
    uart.write_hex(static_cast<pqfw::u32>(hash_result));
    uart.write("\n");
    return hash_result;
  }

  // Negative: a corrupted payload never verifies.
  const int tampered = verify_tampered_image(hash_only);
  if (tampered == 0) {
    uart.write("secure boot tamper check: FAIL (corrupt image accepted)\n");
    return 1;
  }
  uart.write("secure boot tamper check: PASS (rejected)\n");

  // Fail-closed: an all-null engine table must refuse, never accept.
  const pqfw::abi::PqcoreEngineApi null_engine{};
  const int null_result = verify_embedded_image(null_engine);
  if (null_result == 0) {
    uart.write("secure boot fail-closed: FAIL (null engine accepted)\n");
    return 1;
  }
  uart.write("secure boot fail-closed: PASS (null engine refused)\n");

  // Entropy bus driver + DRBG fail-closed. The RV32 engine shim has no DRBG
  // entry point, so the manager must latch instead of inventing randomness.
  pqfw::bsp::QemuTestEntropy test_entropy;
  if (pqfw_app_entropy_check(&engine, &test_entropy) != 0) {
    uart.write("entropy: FAIL (DRBG accepted without a module boundary)\n");
    return 1;
  }
  uart.write("entropy: test source OK, DRBG fail-closed: PASS\n");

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
  uart.write_hex(stack_used_bytes(painted_from));
  uart.write(" of 65536 bytes\n");
  return code;
}
