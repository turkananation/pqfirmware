#ifndef PQFirmware_TEST_SUPPORT_HPP
#define PQFirmware_TEST_SUPPORT_HPP

#include <iostream>

namespace pqfirmware {
namespace test {

inline int& failures() noexcept {
  static int value = 0;
  return value;
}

inline void record(bool condition, const char* text, const char* file, int line) {
  if (!condition) {
    std::cerr << "check failed: " << text << " at " << file << ':' << line << '\n';
    ++failures();
  }
}

}  // namespace test
}  // namespace pqfirmware

// Variadic so template arguments containing commas need no extra parentheses.
#define CHECK(...)                                                              \
  ::pqfirmware::test::record(static_cast<bool>(__VA_ARGS__), #__VA_ARGS__,        \
                             __FILE__, __LINE__)

#endif  // PQFirmware_TEST_SUPPORT_HPP
