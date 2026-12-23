#include <cstdio>

#include "test_support.hpp"

// core
void test_types_checked_math();
void test_result_and_span();
void test_constant_time_helpers();
void test_crc32c_vectors();
// zeroize
void test_zeroize_bytes_and_guard();
void test_zeroize_controller_walk();
// fips
void test_fsm_legal_sequence();
void test_fsm_illegal_transitions();
void test_fsm_transition_matrix();
void test_fsm_service_gate();
void test_fsm_hamming_separation();
void test_service_indicator_layout();
void test_error_latch_redundancy();
void test_self_test_schedule();
// protocol
void test_frame_roundtrip();
void test_frame_rejections();
void test_replay_window_order();
void test_spsc_ring_fifo();
void test_audit_log_chain();
void test_command_router_dispatch();
// boot
void test_image_header_roundtrip();
void test_image_header_rejections();
void test_image_verifier_paths();
void test_anti_rollback_counter();
void test_measured_boot_log();
void test_boot_chain_forward();
void test_boot_chain_rejections();
// fault
void test_fault_handler_latching();
void test_cfi_token_chain();
void test_redundant_comparison();
void test_stack_canary_and_watermark();
void test_mpu_policy_validation();
// bsp
void test_mmio_window_contract();
void test_mmio_access_policy();
void test_mmio_otp_oneway();
void test_mmio_key_vault_zeroize();
void test_sim_drivers();
void test_mmio_security_registers();
void test_mmio_watchdog_window();
void test_mmio_fault_inject_policy();
void test_mmio_doorbell_notifications();
// crypto
void test_entropy_manager_boundary();
void test_drbg_fail_closed();
void test_drbg_reseed_policy();
void test_qemu_test_entropy_source();
void test_lms_state_store_paths();
void test_key_slot_table();
void test_nvm_journal_reserve_commit();
void test_nvm_journal_reservation_burn();
void test_nvm_journal_torn_slot_recovery();
void test_nvm_journal_power_loss_matrix();
void test_nvm_journal_otp_floor();
void test_nvm_journal_key_slot_binding();
void test_nvm_journal_lms_store_coexistence();
void test_nvm_journal_record_layout();
void test_cast_and_pct_runners();
// fault injection
void test_fi_fsm_bitflip();
void test_fi_zeroize_stuck_region();
void test_fi_counter_corruption();
// pqcore binding (real engine when linked)
void test_pqcore_binding_fail_closed();
void test_pqcore_image_boot();
void test_pqcore_pct_and_cast();
void test_pqcore_key_service();
void test_pqcore_lms_routing();
// rv32 secure boot vector
void test_rv32_signed_image_vector();
// attestation quote
void test_attestation_quote();
void test_attestation_real_mldsa();
// A/B update
void test_ab_update_basic();
void test_ab_update_recovery_and_trials();
void test_ab_update_power_loss_matrix();
void test_ab_update_corrupt_store_fails_closed();
// framed transport
void test_frame_stream_decoding();
void test_command_session_dispatch();
void test_command_session_replay();
void test_command_session_fail_closed();
// device lifecycle
void test_lifecycle_forward_only();
void test_lifecycle_damaged_and_policy();
void test_lifecycle_production_lock();
// trap classification
void test_trap_router();
// tamper -> fault -> zeroize wiring
void test_security_monitor();
// signed-leaf handoff crash points and index comparator faults
void test_boot_handoff();
// accelerator HAL: descriptors, rings, doorbells, IRQ and kernel bindings
void test_accelerator();
// SIMD backend selection and counting kernel
void test_simd_backend_selection();
// key vault and PQCore crypto backend
void test_crypto_backend_and_vault();
// production root provisioning software path
void test_provisioning();
// key service commands (keygen/sign/verify/export-public/kem/release)
void test_key_service_commands();
// firmware <-> RTL co-simulation (live only in the verilator target)
void test_verilator_cosim();

int main() {
  test_types_checked_math();
  test_result_and_span();
  test_constant_time_helpers();
  test_crc32c_vectors();

  test_zeroize_bytes_and_guard();
  test_zeroize_controller_walk();

  test_fsm_legal_sequence();
  test_fsm_illegal_transitions();
  test_fsm_transition_matrix();
  test_fsm_service_gate();
  test_fsm_hamming_separation();
  test_service_indicator_layout();
  test_error_latch_redundancy();
  test_self_test_schedule();

  test_frame_roundtrip();
  test_frame_rejections();
  test_replay_window_order();
  test_spsc_ring_fifo();
  test_audit_log_chain();
  test_command_router_dispatch();

  test_image_header_roundtrip();
  test_image_header_rejections();
  test_image_verifier_paths();
  test_anti_rollback_counter();
  test_measured_boot_log();
  test_boot_chain_forward();
  test_boot_chain_rejections();

  test_fault_handler_latching();
  test_cfi_token_chain();
  test_redundant_comparison();
  test_stack_canary_and_watermark();
  test_mpu_policy_validation();

  test_mmio_window_contract();
  test_mmio_access_policy();
  test_mmio_otp_oneway();
  test_mmio_key_vault_zeroize();
  test_sim_drivers();
  test_mmio_security_registers();
  test_mmio_watchdog_window();
  test_mmio_fault_inject_policy();
  test_mmio_doorbell_notifications();

  test_entropy_manager_boundary();
  test_drbg_fail_closed();
  test_drbg_reseed_policy();
  test_qemu_test_entropy_source();
  test_lms_state_store_paths();
  test_key_slot_table();
  test_nvm_journal_reserve_commit();
  test_nvm_journal_reservation_burn();
  test_nvm_journal_torn_slot_recovery();
  test_nvm_journal_power_loss_matrix();
  test_nvm_journal_otp_floor();
  test_nvm_journal_key_slot_binding();
  test_nvm_journal_lms_store_coexistence();
  test_nvm_journal_record_layout();
  test_cast_and_pct_runners();

  test_fi_fsm_bitflip();
  test_fi_zeroize_stuck_region();
  test_fi_counter_corruption();

  test_pqcore_binding_fail_closed();
  test_pqcore_image_boot();
  test_pqcore_pct_and_cast();
  test_pqcore_key_service();
  test_pqcore_lms_routing();

  test_rv32_signed_image_vector();

  test_attestation_quote();
  test_attestation_real_mldsa();

  test_ab_update_basic();
  test_ab_update_recovery_and_trials();
  test_ab_update_power_loss_matrix();
  test_ab_update_corrupt_store_fails_closed();

  test_frame_stream_decoding();
  test_command_session_dispatch();
  test_command_session_replay();
  test_command_session_fail_closed();

  test_lifecycle_forward_only();
  test_lifecycle_damaged_and_policy();
  test_lifecycle_production_lock();

  test_trap_router();

  test_security_monitor();

  test_boot_handoff();

  test_accelerator();

  test_simd_backend_selection();

  test_crypto_backend_and_vault();

  test_provisioning();

  test_key_service_commands();

  test_verilator_cosim();

  std::printf("pqfw layered host tests: %u checks, %u failures\n",
              pqfw::test::checks, pqfw::test::failures);
  if (pqfw::test::failures != 0U) {
    std::printf("RESULT: FAIL\n");
    return 1;
  }
  std::printf("RESULT: PASS\n");
  return 0;
}
