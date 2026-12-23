// Standalone driver for the fault-injection and power-loss matrices.
//
// The main host suite already runs these tests; this binary links only the
// fault-injection and power-loss test translation units plus the layered
// library, so the CI job can report them as their own gate instead of relying
// on the aggregate suite. The test bodies are unchanged and come from
// tests/fault_inject/ and tests/unit/.

#include <cstdio>

#include "test_support.hpp"

void test_fi_fsm_bitflip();
void test_fi_zeroize_stuck_region();
void test_fi_counter_corruption();
void test_boot_handoff();
void test_nvm_journal_power_loss_matrix();

int main() {
  test_fi_fsm_bitflip();
  test_fi_zeroize_stuck_region();
  test_fi_counter_corruption();
  test_boot_handoff();
  test_nvm_journal_power_loss_matrix();

  std::printf("pqfw fault-injection + power-loss: %u checks, %u failures\n",
              pqfw::test::checks, pqfw::test::failures);
  if (pqfw::test::failures != 0U) {
    std::printf("RESULT: FAIL\n");
    return 1;
  }
  std::printf("RESULT: PASS\n");
  return 0;
}
