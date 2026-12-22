#include <iostream>

#include "test_support.hpp"

void test_descriptor_layout();
void test_descriptor_word_codec();
void test_descriptor_validation();
void test_completion_contract();
void test_crc32c_vectors();

void test_ring_fifo_wrap();
void test_ring_full_empty();
void test_ring_crc_rejection();
void test_ring_spsc_stress();

void test_register_identity();
void test_register_bounds();
void test_register_access_policy();
void test_key_vault_paths();
void test_otp_write_once();
void test_fault_latch_and_zeroize();

void test_router_replay_rejection();
void test_router_gap_rejection();
void test_router_crc_fault_sticky();
void test_router_zeroize_path();
void test_router_backpressure();
void test_router_field_rejection();
void test_router_bounded_poll();
void test_router_watchdog();

void test_end_to_end_request_response();
void test_end_to_end_irq();

int main() {
  test_descriptor_layout();
  test_descriptor_word_codec();
  test_descriptor_validation();
  test_completion_contract();
  test_crc32c_vectors();

  test_ring_fifo_wrap();
  test_ring_full_empty();
  test_ring_crc_rejection();
  test_ring_spsc_stress();

  test_register_identity();
  test_register_bounds();
  test_register_access_policy();
  test_key_vault_paths();
  test_otp_write_once();
  test_fault_latch_and_zeroize();

  test_router_replay_rejection();
  test_router_gap_rejection();
  test_router_crc_fault_sticky();
  test_router_zeroize_path();
  test_router_backpressure();
  test_router_field_rejection();
  test_router_bounded_poll();
  test_router_watchdog();

  test_end_to_end_request_response();
  test_end_to_end_irq();

  if (pqfirmware::test::failures() != 0) {
    std::cerr << pqfirmware::test::failures() << " check(s) failed\n";
    return 1;
  }
  std::cout << "pqfirmware host tests: passed\n";
  return 0;
}
