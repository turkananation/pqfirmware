// Fault injection: monotonic counters and redundant copies.
//
// Covers the anti-rollback OTP counter, the replay window at 64-bit wrap, and
// the sticky error latch. Every corrupted representation must be rejected,
// never repaired silently.

#include "pqfw/boot/anti_rollback.hpp"
#include "pqfw/fips/error_latch.hpp"
#include "pqfw/protocol/replay_window.hpp"
#include "sim_host/sim_otp.hpp"
#include "test_support.hpp"

void test_fi_counter_corruption() {
  // Anti-rollback: a non-thermometer OTP word is rejected at initialization.
  {
    pqfw::bsp::SimOtp otp;
    PQFW_CHECK(otp.burn_word(2U, pqfw::boot::AntiRollback::encode_counter(4U)).is_ok());
    pqfw::boot::AntiRollback counter(otp, 2U);
    PQFW_CHECK(counter.initialize().is_ok());
    PQFW_CHECK(counter.current().value() == 4U);

    otp.inject_torn_word(2U, 0x5U);  // 0b0101: popcount 2 but not thermometer
    PQFW_CHECK(!pqfw::boot::AntiRollback::is_valid_counter_word(0x5U));
    // commit re-reads the hardware and refuses to trust its cached copy.
    PQFW_CHECK(counter.commit(5U).error() == pqfw::Error::kIntegrityFailed);
    PQFW_CHECK(counter.is_poisoned());
    PQFW_CHECK(counter.current().error() == pqfw::Error::kFaultLatched);
  }

  // A torn burn that leaves an extra bit poisons the instance.
  {
    pqfw::bsp::SimOtp otp;
    pqfw::boot::AntiRollback counter(otp, 3U);
    PQFW_CHECK(counter.initialize().is_ok());
    PQFW_CHECK(counter.commit(3U).is_ok());
    otp.inject_torn_word(3U, pqfw::boot::AntiRollback::encode_counter(7U));
    PQFW_CHECK(counter.commit(5U).error() == pqfw::Error::kIntegrityFailed);
    PQFW_CHECK(counter.is_poisoned());
  }

  // Replay window across the 64-bit wrap boundary.
  {
    pqfw::protocol::ReplayWindow window(0xFFFFFFFFFFFFFFF0ULL, true);
    PQFW_CHECK(window.accept(0xFFFFFFFFFFFFFFFFULL) ==
               pqfw::protocol::ReplayWindow::Outcome::kAccepted);
    PQFW_CHECK(window.accept(0xFFFFFFFFFFFFFFFFULL) ==
               pqfw::protocol::ReplayWindow::Outcome::kReplay);
    // The previously accepted F0 is still inside the window (distance 15).
    PQFW_CHECK(window.accept(0xFFFFFFFFFFFFFFF0ULL) ==
               pqfw::protocol::ReplayWindow::Outcome::kReplay);
    // Distance 16 is unseen and accepted.
    PQFW_CHECK(window.accept(0xFFFFFFFFFFFFFFEFULL) ==
               pqfw::protocol::ReplayWindow::Outcome::kAccepted);
    // Far behind the window.
    PQFW_CHECK(window.accept(0xFFFFFFFFFFFFFF00ULL) ==
               pqfw::protocol::ReplayWindow::Outcome::kTooOld);
    PQFW_CHECK(window.accept(0U) ==
               pqfw::protocol::ReplayWindow::Outcome::kInvalid);
  }

#if defined(PQFW_FAULT_INJECTION)
  // A corrupted latch can never be cleared, only repaired by recording the
  // corruption itself.
  {
    pqfw::fips::ErrorLatch latch;
    latch.latch(pqfw::fips::ErrorCode::kCanary);
    PQFW_CHECK(latch.is_consistent());
    latch.inject_corruption_for_test(0U);
    PQFW_CHECK(!latch.is_consistent());
    PQFW_CHECK(latch.requires_zeroize());
    PQFW_CHECK(latch.clear(true).error() == pqfw::Error::kIntegrityFailed);
    latch.latch(pqfw::fips::ErrorCode::kEntropy);
    PQFW_CHECK((latch.value() & pqfw::fips::error_mask(pqfw::fips::ErrorCode::kCorruption)) != 0U);
  }
#endif
}
