#include "qemu_riscv32/pqcore_rv32_engine.hpp"

#include "pqfw/config.hpp"
#include "pqfw/core/types.hpp"

#if defined(PQFW_HAVE_PQCORE_RV32)

// C ABI exported by rust/pqcore_rv32_shim (no_std PQCore hash + ML-DSA +
// LMS/HSS).
extern "C" {
int pqfw_rv32_sha3_256(const pqfw::u8* data, pqfw::u32 len,
                      pqfw::u8* out) noexcept;
int pqfw_rv32_mldsa65_verify(const pqfw::u8* public_key,
                            pqfw::u32 public_key_len,
                            const pqfw::u8* message, pqfw::u32 message_len,
                            const pqfw::u8* context, pqfw::u32 context_len,
                            const pqfw::u8* signature,
                            pqfw::u32 signature_len) noexcept;
int pqfw_rv32_lms_verify(const pqfw::u8* public_key,
                        pqfw::u32 public_key_len, const pqfw::u8* message,
                        pqfw::u32 message_len, const pqfw::u8* signature,
                        pqfw::u32 signature_len) noexcept;
int pqfw_rv32_hss_verify(const pqfw::u8* public_key,
                        pqfw::u32 public_key_len, const pqfw::u8* message,
                        pqfw::u32 message_len, const pqfw::u8* signature,
                        pqfw::u32 signature_len) noexcept;
int pqfw_rv32_hss_levels(const pqfw::u8* public_key,
                         pqfw::u32 public_key_len,
                         pqfw::u32* levels_out) noexcept;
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

// ML-DSA-65 verify adapter (matching pqcore_mldsa65_verify). PQCore reduced
// the RV32 verify stack high-water from 116,484 to 46,228 bytes (commit
// d4faf2d), so it fits the 64 KiB normative budget and is bound here. The
// shim performs no lifecycle or self-tests, so the indicator stays
// non-approved and is never overridden.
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

// Adapters matching pqcore_lms_verify / pqcore_hss_verify: no context
// parameter, so the caller stages header prefix and payload into one message.
extern "C" abi::PqcoreError shim_lms_verify(
    abi::PqcoreModule module, abi::PqcoreConstBuffer public_key,
    abi::PqcoreConstBuffer message, abi::PqcoreConstBuffer signature,
    abi::PqcoreServiceOutput* service_out) noexcept {
  static_cast<void>(module);
  if (service_out != nullptr) {
    service_out->indicator = 1U;  // non-approved, never overridden
    service_out->written = 0U;
  }
  const int result =
      pqfw_rv32_lms_verify(public_key.data, public_key.len, message.data,
                           message.len, signature.data, signature.len);
  if (result != 0) {
    return abi::PqcoreError{abi::kPqcoreAuthenticationFailed, 2U};
  }
  return abi::PqcoreError{abi::kPqcoreOk, 0U};
}

extern "C" abi::PqcoreError shim_hss_verify(
    abi::PqcoreModule module, abi::PqcoreConstBuffer public_key,
    abi::PqcoreConstBuffer message, abi::PqcoreConstBuffer signature,
    abi::PqcoreServiceOutput* service_out) noexcept {
  static_cast<void>(module);
  if (service_out != nullptr) {
    service_out->indicator = 1U;  // non-approved, never overridden
    service_out->written = 0U;
  }
  const int result =
      pqfw_rv32_hss_verify(public_key.data, public_key.len, message.data,
                           message.len, signature.data, signature.len);
  if (result != 0) {
    return abi::PqcoreError{abi::kPqcoreAuthenticationFailed, 2U};
  }
  return abi::PqcoreError{abi::kPqcoreOk, 0U};
}

extern "C" abi::PqcoreError shim_hss_levels(const u8* public_key,
                                            u32 public_key_len,
                                            u32* levels_out) noexcept {
  const int result = pqfw_rv32_hss_levels(public_key, public_key_len, levels_out);
  if (result != 0) {
    return abi::PqcoreError{abi::kPqcoreInvalidArgument, 1U};
  }
  return abi::PqcoreError{abi::kPqcoreOk, 0U};
}

}  // namespace

bool rv32_engine_available() noexcept { return true; }

const abi::PqcoreEngineApi& rv32_engine_api() noexcept {
  static const abi::PqcoreEngineApi table = [] {
    abi::PqcoreEngineApi api{};
    api.module_sha3_256 = &shim_sha3_256;
    // ML-DSA-65 verify fits the normative 64 KiB stack after PQCore's
    // optimization (measured 46,228 bytes standalone); LMS/HSS stay bound as
    // the hash-based alternatives.
    api.mldsa65_verify = &shim_mldsa65_verify;
    api.lms_verify = &shim_lms_verify;
    api.hss_verify = &shim_hss_verify;
    api.hss_public_key_levels = &shim_hss_levels;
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
