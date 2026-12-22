#include <array>

#include "pqfw/core/zeroize.hpp"
#include "pqfw/fips/zeroize_controller.hpp"
#include "test_support.hpp"

void test_zeroize_bytes_and_guard() {
  std::array<pqfw::u32, 4> secret{1U, 2U, 3U, 4U};
  PQFW_CHECK(!pqfw::is_zeroized(&secret));
  pqfw::secure_zeroize_array(secret.data(), secret.size());
  PQFW_CHECK(pqfw::is_zeroized(&secret));
  for (pqfw::usize index = 0U; index < secret.size(); ++index) {
    PQFW_CHECK(secret[index] == 0U);
  }

  pqfw::Zeroizing<pqfw::u32> guard(0xDEADBEEFU);
  PQFW_CHECK(guard.get() == 0xDEADBEEFU);
  guard.get() = 7U;
  PQFW_CHECK(guard.get() == 7U);

  std::array<pqfw::u8, 3> bytes{0x11U, 0x22U, 0x33U};
  pqfw::secure_zeroize_array(bytes.data(), bytes.size());
  PQFW_CHECK(pqfw::is_zeroized(&bytes));
}

void test_zeroize_controller_walk() {
  std::array<pqfw::u8, 16> first{};
  std::array<pqfw::u8, 32> second{};
  for (pqfw::usize index = 0U; index < first.size(); ++index) {
    first[index] = static_cast<pqfw::u8>(index + 1U);
  }
  for (pqfw::usize index = 0U; index < second.size(); ++index) {
    second[index] = static_cast<pqfw::u8>(0xA5U ^ index);
  }

  pqfw::fips::ZeroizeController controller;
  PQFW_CHECK(controller.add_region(first.data(), first.size(), 1U).is_ok());
  PQFW_CHECK(controller.add_region(second.data(), second.size(), 2U).is_ok());
  PQFW_CHECK(controller.add_region(first.data(), first.size(), 1U).is_err());
  PQFW_CHECK(controller.add_region(nullptr, 4U, 3U).is_err());
  PQFW_CHECK(controller.add_region(second.data(), 0U, 3U).is_err());
  PQFW_CHECK(controller.region_count() == 2U);

  // Capacity is fixed: 14 more distinct ids fit, the 17th does not.
  for (pqfw::u32 id = 3U; id <= 16U; ++id) {
    PQFW_CHECK(controller.add_region(first.data(), 4U, id).is_ok());
  }
  PQFW_CHECK(controller.add_region(first.data(), 4U, 17U).is_err());

  PQFW_CHECK(controller.zeroize_all().is_ok());
  PQFW_CHECK(controller.is_zeroized());
  PQFW_CHECK(pqfw::is_zeroized(&first));
  PQFW_CHECK(pqfw::is_zeroized(&second));

  // Idempotent.
  PQFW_CHECK(controller.zeroize_all().is_ok());
  PQFW_CHECK(controller.is_zeroized());
}
