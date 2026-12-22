// Fault injection: zeroization path.
//
// A region that cannot be cleared must fail the whole walk closed, and the
// injected failure must never be reported as success.

#include <array>

#include "pqfw/core/zeroize.hpp"
#include "pqfw/fips/zeroize_controller.hpp"
#include "test_support.hpp"

void test_fi_zeroize_stuck_region() {
  std::array<pqfw::u8, 8> first{};
  std::array<pqfw::u8, 8> second{};
  for (pqfw::usize index = 0U; index < first.size(); ++index) {
    first[index] = static_cast<pqfw::u8>(0x10U + index);
    second[index] = static_cast<pqfw::u8>(0x80U + index);
  }

  pqfw::fips::ZeroizeController controller;
  PQFW_CHECK(controller.add_region(first.data(), first.size(), 1U).is_ok());
  PQFW_CHECK(controller.add_region(second.data(), second.size(), 2U).is_ok());

  // Pretend the byte at (region 1, byte 3) reads back non-zero.
  controller.inject_verification_failure(1U, 3U);
  PQFW_CHECK(controller.zeroize_all().error() == pqfw::Error::kZeroizeFailed);
  PQFW_CHECK(!controller.is_zeroized());
  // The writes still happened: the failure is in verification, not in a
  // skipped region.
  PQFW_CHECK(pqfw::is_zeroized(&first));
  PQFW_CHECK(pqfw::is_zeroized(&second));

  // Clearing the injection lets the idempotent walk succeed.
  controller.clear_injection();
  PQFW_CHECK(controller.zeroize_all().is_ok());
  PQFW_CHECK(controller.is_zeroized());

  // An out-of-range injection is ignored rather than armed.
  controller.inject_verification_failure(99U, 99U);
  PQFW_CHECK(controller.zeroize_all().is_ok());
}
