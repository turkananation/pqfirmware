#include "qemu_riscv32/pqcore_rv32_engine.hpp"

#include "pqfw/config.hpp"
#include "pqfw/core/types.hpp"

#if defined(PQFW_HAVE_PQCORE_RV32)

// C ABI exported by rust/pqcore_rv32_shim (no_std PQCore hash + ML-DSA).
extern "C" {
int pqfw_rv32_sha3_256(const pqfw::u8* data, pqfw::u32 len,
                      pqfw::u8* out) noexcept;
int pqfw_rv32_mldsa65_verify(const pqfw::u8* public_key,
                            pqfw::u32 public_key_len,
                            const pqfw::u8* message, pqfw::u32 message_len,
                            const pqfw::u8* context, pqfw::u32 context_len,
                            const pqfw::u8* signature,
                            pqfw::u32 signature_len) noexcept;
}

namespace pqfw {
namespace bsp {

namespace {

// Adapter matching pqcore_module_sha3_256. The shim owns no module state, so
// the handle is ignored; the service indicator is set to "non-approved"
// because this bring-up binding performs no lifecycle or self-tests.
extern "C" abi::PqcoreError shim_sha3_256(
    abi::PqcoreModule module, const u8* input_data, u32 input_len,
    u8* digest_out, abi::PqcoreServiceOutput* service_out) noexcept {
  static_cast<void>(module);
  if (service_out != nullptr) {
    service_out->indicator = 1U;  // non-approved, never overridden
    service_out->written = 0U;
  }
  const int result = pqfw_rv32_sha3_256(input_data, input_len, digest_out);
  if (result != 0) {
    return abi::PqcoreError{abi::kPqcoreInternal, 1U};
  }
  if (service_out != nullptr) {
    service_out->written = static_cast<u32>(pqfw::kHashBytes);
  }
  return abi::PqcoreError{abi::kPqcoreOk, 0U};
}

// Adapter matching pqcore_mldsa65_verify: context and message are passed
// separately, exactly like the full C ABI.
extern "C" abi::PqcoreError shim_mldsa65_verify(
    abi::PqcoreModule module, abi::PqcoreConstBuffer public_key,
    abi::PqcoreConstBuffer message, abi::PqcoreConstBuffer context,
    abi::PqcoreConstBuffer signature,
    abi::PqcoreServiceOutput* service_out) noexcept {
  static_cast<void>(module);
  if (service_out != nullptr) {
    service_out->indicator = 1U;  // non-approved, never overridden
    service_out->written = 0U;
  }
  const int result = pqfw_rv32_mldsa65_verify(
      public_key.data, public_key.len, message.data, message.len, context.data,
      context.len, signature.data, signature.len);
  if (result != 0) {
    return abi::PqcoreError{abi::kPqcoreAuthenticationFailed, 2U};
  }
  return abi::PqcoreError{abi::kPqcoreOk, 0U};
}

}  // namespace

bool rv32_engine_available() noexcept { return true; }

const abi::PqcoreEngineApi& rv32_engine_api() noexcept {
  static const abi::PqcoreEngineApi table = [] {
    abi::PqcoreEngineApi api{};
    api.module_sha3_256 = &shim_sha3_256;
    api.mldsa65_verify = &shim_mldsa65_verify;
    return api;
  }();
  return table;
}

}  // namespace bsp
}  // namespace pqfw

#else  // !PQFW_HAVE_PQCORE_RV32

namespace pqfw {
namespace bsp {

bool rv32_engine_available() noexcept { return false; }

const abi::PqcoreEngineApi& rv32_engine_api() noexcept {
  static const abi::PqcoreEngineApi table{};
  return table;
}

}  // namespace bsp
}  // namespace pqfw

#endif  // PQFW_HAVE_PQCORE_RV32
