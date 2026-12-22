#include <array>

#include "pqfw/core/crc32c.hpp"
#include "pqfw/core/ct.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "test_support.hpp"

void test_types_checked_math() {
  pqfw::u32 out = 0U;
  PQFW_CHECK(pqfw::add_overflow32(0xFFFFFFFFU, 1U, out));
  PQFW_CHECK(!pqfw::add_overflow32(1U, 2U, out));
  PQFW_CHECK(out == 3U);
  PQFW_CHECK(pqfw::mul_overflow32(0x10000U, 0x10000U, out));
  PQFW_CHECK(!pqfw::mul_overflow32(6U, 7U, out));
  PQFW_CHECK(out == 42U);
  PQFW_CHECK(pqfw::align_up32(5U, 4U, out));
  PQFW_CHECK(out == 8U);
  PQFW_CHECK(!pqfw::align_up32(5U, 3U, out));
  PQFW_CHECK(!pqfw::align_up32(0xFFFFFFFFU, 4U, out));
  PQFW_CHECK(pqfw::popcount32(0xF0F0U) == 8U);
  PQFW_CHECK(pqfw::hamming_distance32(0xFFFF0000U, 0x0000FFFFU) == 32U);
  PQFW_CHECK(pqfw::rotate_left32(0x80000001U, 1U) == 0x00000003U);
  PQFW_CHECK(pqfw::rotate_right32(pqfw::rotate_left32(0x12345678U, 9U), 9U) ==
             0x12345678U);
  PQFW_CHECK(pqfw::is_power_of_two(1024U));
  PQFW_CHECK(!pqfw::is_power_of_two(0U));
  PQFW_CHECK(!pqfw::is_power_of_two(3U));

  std::array<pqfw::u8, 4> bytes{};
  pqfw::write_be32(bytes.data(), 0x11223344U);
  PQFW_CHECK(bytes[0] == 0x11U && bytes[3] == 0x44U);
  PQFW_CHECK(pqfw::read_be32(bytes.data()) == 0x11223344U);
  pqfw::write_le32(bytes.data(), 0x11223344U);
  PQFW_CHECK(bytes[0] == 0x44U && bytes[3] == 0x11U);
  PQFW_CHECK(pqfw::read_le32(bytes.data()) == 0x11223344U);
}

void test_result_and_span() {
  pqfw::Result<pqfw::u32> good(7U);
  PQFW_CHECK(good.is_ok());
  PQFW_CHECK(good.value() == 7U);
  pqfw::Result<pqfw::u32> bad(pqfw::Error::kOutOfRange);
  PQFW_CHECK(bad.is_err());
  PQFW_CHECK(bad.error() == pqfw::Error::kOutOfRange);
  PQFW_CHECK(bad.value_or(9U) == 9U);

  pqfw::Result<void> nothing;
  PQFW_CHECK(nothing.is_ok());
  pqfw::Result<void> failed(pqfw::Error::kBusy);
  PQFW_CHECK(failed.is_err());

  std::array<pqfw::u8, 8> storage{};
  pqfw::Span<pqfw::u8> span(storage.data(), storage.size());
  PQFW_CHECK(span.size() == 8U);
  PQFW_CHECK(!span.empty());
  pqfw::u8 value = 0U;
  PQFW_CHECK(!span.try_get(8U, value));
  PQFW_CHECK(span.try_get(3U, value));
  const pqfw::Result<pqfw::Span<pqfw::u8>> sub = span.subspan(2U, 4U);
  PQFW_CHECK(sub.is_ok());
  PQFW_CHECK(sub.value().size() == 4U);
  PQFW_CHECK(span.subspan(6U, 3U).is_err());
  PQFW_CHECK(span.subspan(9U, 0U).is_err());

  pqfw::ConstByteSpan read_only(span);
  PQFW_CHECK(read_only.size() == 8U);

  std::array<pqfw::u8, 4> bytes{0x01U, 0x02U, 0x03U, 0x04U};
  PQFW_CHECK(pqfw::read_be16(pqfw::ConstByteSpan(bytes.data(), 2U), 0U).value() ==
             0x0102U);
  PQFW_CHECK(pqfw::read_be32(pqfw::ConstByteSpan(bytes.data(), 4U), 0U).value() ==
             0x01020304U);
  PQFW_CHECK(pqfw::read_be32(pqfw::ConstByteSpan(bytes.data(), 2U), 0U).is_err());
}

void test_constant_time_helpers() {
  PQFW_CHECK(pqfw::ct_is_zero32(0U) == 0xFFFFFFFFU);
  PQFW_CHECK(pqfw::ct_is_zero32(1U) == 0U);
  PQFW_CHECK(pqfw::ct_equal32(0xDEADBEEFU, 0xDEADBEEFU) == 0xFFFFFFFFU);
  PQFW_CHECK(pqfw::ct_equal32(0xDEADBEEFU, 0xDEADBEEEU) == 0U);
  PQFW_CHECK(pqfw::ct_select32(0xFFFFFFFFU, 0xAAU, 0xBBU) == 0xAAU);
  PQFW_CHECK(pqfw::ct_select32(0U, 0xAAU, 0xBBU) == 0xBBU);
  PQFW_CHECK(pqfw::ct_mask(true) == 0xFFFFFFFFU);
  PQFW_CHECK(pqfw::ct_mask(false) == 0U);

  const std::array<pqfw::u8, 4> left{1U, 2U, 3U, 4U};
  const std::array<pqfw::u8, 4> same{1U, 2U, 3U, 4U};
  const std::array<pqfw::u8, 4> different{1U, 2U, 3U, 5U};
  PQFW_CHECK(pqfw::ct_equal_bytes(left.data(), same.data(), left.size()));
  PQFW_CHECK(!pqfw::ct_equal_bytes(left.data(), different.data(), left.size()));

  std::array<pqfw::u8, 4> destination{9U, 9U, 9U, 9U};
  pqfw::ct_copy_if(0xFFFFFFFFU, left.data(), destination.data(), left.size());
  PQFW_CHECK(destination == left);
  pqfw::ct_copy_if(0U, different.data(), destination.data(), left.size());
  PQFW_CHECK(destination == left);
}

void test_crc32c_vectors() {
  const std::array<pqfw::u8, 9> check{'1', '2', '3', '4', '5', '6', '7', '8', '9'};
  PQFW_CHECK(pqfw::crc32c(pqfw::ConstByteSpan(check.data(), check.size())) ==
             pqfw::kCrc32cCheck);

  pqfw::u32 incremental = 0xFFFFFFFFU;
  for (pqfw::usize index = 0U; index < check.size(); ++index) {
    incremental = pqfw::crc32c_update(incremental, check[index]);
  }
  PQFW_CHECK(~incremental == pqfw::kCrc32cCheck);

  const std::array<pqfw::u8, 4> empty{};
  PQFW_CHECK(pqfw::crc32c(pqfw::ConstByteSpan(empty.data(), 0U)) == 0U);

  const pqfw::u32 words[2] = {0x01020304U, 0xA0B0C0D0U};
  const std::array<pqfw::u8, 8> bytes{0x01U, 0x02U, 0x03U, 0x04U,
                                     0xA0U, 0xB0U, 0xC0U, 0xD0U};
  PQFW_CHECK(pqfw::crc32c_words(words, 2U) ==
             pqfw::crc32c(pqfw::ConstByteSpan(bytes.data(), bytes.size())));
}
