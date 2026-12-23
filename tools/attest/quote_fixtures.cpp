// Prints the embedded boot test images and the RV32 transport LMS public key
// as hex, one `name=hex` line each, for the attestation cross-checks.
//
// The public key is derived at run time from the same public test seed the
// RV32 firmware uses (bsp/qemu_riscv32/lms_test_signer.cpp), so this tool never
// duplicates the key material. It links rust/pqcore_rv32_shim built for the
// host; the verifier is a separate tool linked against PQCore's C ABI.
//
// Usage: quote_fixtures

#include <array>
#include <cstdio>

#include "pqfw/core/span.hpp"
#include "qemu_riscv32/lms_test_signer.hpp"
#include "qemu_riscv32/signed_test_image.hpp"
#include "qemu_riscv32/signed_test_image_lms.hpp"

#if defined(PQFW_HOST_SHIM_STUBS)
// The shim is a firmware staticlib: it expects the linker symbols and the
// entropy callback the firmware supplies. When it is linked into a host-side
// fixture (cross-compiled for riscv64 and run under qemu-riscv64), these stubs
// satisfy the archive's relocations. The fixture only calls the test-key
// derivation, which touches neither the stack guard nor the DRBG.
extern "C" {
alignas(16) unsigned char _sstack[65536];
unsigned char _estack[1];
int pqfw_entropy_fill(unsigned char* out, unsigned int len) {
  for (unsigned int index = 0; index < len; ++index) {
    out[index] = static_cast<unsigned char>(index & 0xFFU);
  }
  return 0;
}
}
#endif

namespace {

template <typename Array>
void print_hex(const char* name, const Array& bytes) {
  std::printf("%s=", name);
  for (const auto byte : bytes) {
    std::printf("%02x", static_cast<unsigned>(byte));
  }
  std::printf("\n");
}

}  // namespace

int main() {
  std::array<pqfw::u8, pqfw::bsp::kLmsTestPublicKeyBytes> public_key{};
  if (pqfw::bsp::lms_test_public_key(
          pqfw::ByteSpan(public_key.data(), public_key.size())).is_err()) {
    std::printf("lms_test_public_key failed\n");
    return 1;
  }
  print_hex("lms_test_public_key", public_key);
  print_hex("lms_signed_image", pqfw::bsp::kRv32LmsSignedImage);
  print_hex("hss_signed_image", pqfw::bsp::kRv32HssSignedImage);
  print_hex("mldsa_signed_image", pqfw::bsp::kRv32SignedImage);
  return 0;
}
