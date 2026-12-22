#ifndef PQFW_TEST_SUPPORT_HPP
#define PQFW_TEST_SUPPORT_HPP

#include <cstdio>

namespace pqfw {
namespace test {

inline unsigned checks = 0U;
inline unsigned failures = 0U;

inline void record(bool condition, const char* expression, const char* file,
                   int line) {
  ++checks;
  if (!condition) {
    ++failures;
    std::printf("FAIL %s at %s:%d\n", expression, file, line);
  }
}

inline void record_counts(unsigned /*expected_checks*/, const char* name) {
  std::printf("%-44s %6u checks, %6u failures\n", name, checks, failures);
}

}  // namespace test
}  // namespace pqfw

// Variadic so template arguments containing commas need no extra parentheses.
#define PQFW_CHECK(...)                                                     \
  ::pqfw::test::record(static_cast<bool>(__VA_ARGS__), #__VA_ARGS__,          \
                       __FILE__, __LINE__)

#endif  // PQFW_TEST_SUPPORT_HPP
