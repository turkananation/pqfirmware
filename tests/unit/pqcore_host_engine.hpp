#ifndef PQFW_TEST_PQCORE_HOST_ENGINE_HPP
#define PQFW_TEST_PQCORE_HOST_ENGINE_HPP

// Host-side pqcore engine adapter.
//
// When the test build is linked against the pqcore C ABI
// (PQFW_HAVE_PQCORE), this brings up one operational module and exposes the
// function table. Otherwise every accessor reports "not available" and the
// callers exercise the fail-closed paths only.

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace test {

[[nodiscard]] bool host_engine_available() noexcept;

// Creates the module, runs integrity + self tests, seeds the DRBG, declares
// the test entropy source, and finalizes it. Idempotent.
[[nodiscard]] Result<void> host_engine_init() noexcept;

void host_engine_shutdown() noexcept;

// Function table, or nullptr when pqcore is not linked.
[[nodiscard]] const abi::PqcoreEngineApi* host_engine_api() noexcept;

// Operational module handle, or 0 when not initialized.
[[nodiscard]] abi::PqcoreModule host_engine_module() noexcept;

// A fresh module that has passed the integrity check and is therefore in the
// self-testing state, for running CAST. The caller destroys it.
[[nodiscard]] Result<abi::PqcoreModule> host_engine_create_self_test_module() noexcept;

[[nodiscard]] Result<void> host_engine_destroy_module(abi::PqcoreModule module) noexcept;

}  // namespace test
}  // namespace pqfw

#endif  // PQFW_TEST_PQCORE_HOST_ENGINE_HPP
