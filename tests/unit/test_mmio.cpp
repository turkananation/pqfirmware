#include <array>

#include "pqfw/abi/pqforge_hal_regs.hpp"
#include "sim_host/sim_mmio.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::bsp::SimFault;
using pqfw::bsp::SimMmio;

u32 fault_bits(SimFault fault) {
  return static_cast<u32>(fault);
}

}  // namespace

void test_mmio_window_contract() {
  SimMmio mmio;
  PQFW_CHECK(mmio.window_bytes() == pqfw::kMmioWindowBytes);
  PQFW_CHECK(mmio.window_bytes() == 0x10000U);
  PQFW_CHECK(SimMmio::kWindowWords == 0x4000U);

  // Version and magic registers come from the generated contract.
  PQFW_CHECK(mmio.read32(SimMmio::csr_absolute(pqfw::abi::hal_regs::kCsrVersion))
                 .value() == pqfw::abi::kVersionValue);
  PQFW_CHECK(mmio
                 .read32(SimMmio::reserved_absolute(
                     pqfw::abi::hal_regs::kReservedMagic))
                 .value() == pqfw::abi::hal_regs::kReservedMagicValue);

  // Ring geometry is sized from the real ABI entries.
  PQFW_CHECK(pqfw::abi::hal_regs::kDescriptorSlotBytes == 32U);
  PQFW_CHECK(pqfw::abi::hal_regs::kCompletionSlotBytes == 16U);
  PQFW_CHECK(pqfw::abi::hal_regs::kH2dRingEntries == 64U);
  PQFW_CHECK(pqfw::abi::hal_regs::kD2hRingEntries == 64U);
  PQFW_CHECK(pqfw::abi::hal_regs::kH2dRingOffset +
                 pqfw::abi::hal_regs::kH2dRingBytes <=
             pqfw::abi::hal_regs::kCsrWindowBytes);
  PQFW_CHECK(pqfw::abi::hal_regs::kD2hRingOffset +
                 pqfw::abi::hal_regs::kD2hRingBytes <=
             pqfw::abi::hal_regs::kMailboxWindowBytes);

  // OTP is inside the reserved window and outside the mailbox window.
  PQFW_CHECK(pqfw::abi::hal_regs::kOtpAbsoluteOffset >=
             pqfw::abi::hal_regs::kReservedWindowOffset);
  PQFW_CHECK(pqfw::abi::hal_regs::kOtpAbsoluteOffset +
                 pqfw::abi::hal_regs::kOtpBytes <=
             pqfw::abi::hal_regs::kReservedWindowOffset +
                 pqfw::abi::hal_regs::kReservedWindowBytes);
  PQFW_CHECK(pqfw::abi::hal_regs::kOtpAbsoluteOffset >=
             pqfw::abi::hal_regs::kMailboxWindowOffset +
                 pqfw::abi::hal_regs::kMailboxWindowBytes);
}

void test_mmio_access_policy() {
  SimMmio mmio;
  // Read-only registers reject writes.
  PQFW_CHECK(mmio.write32(SimMmio::csr_absolute(pqfw::abi::hal_regs::kCsrVersion),
                          1U)
                 .error() == pqfw::Error::kPolicyDenied);
  PQFW_CHECK((mmio.faults() & fault_bits(SimFault::kPolicy)) != 0U);
  mmio.clear_faults();

  // Key vault data is write-only.
  PQFW_CHECK(mmio
                 .read32(SimMmio::key_vault_absolute(
                     pqfw::abi::hal_regs::kKeyVaultData))
                 .error() == pqfw::Error::kPolicyDenied);
  PQFW_CHECK((mmio.faults() & fault_bits(SimFault::kPolicy)) != 0U);
  mmio.clear_faults();

  // Alignment and bounds are enforced.
  PQFW_CHECK(mmio.read32(1U).error() == pqfw::Error::kInvalidArgument);
  PQFW_CHECK((mmio.faults() & fault_bits(SimFault::kBus)) != 0U);
  PQFW_CHECK(mmio.read32(0x10000U).error() == pqfw::Error::kOutOfRange);
  PQFW_CHECK(mmio.read32(0xFFFFFFFCU).error() == pqfw::Error::kOutOfRange);
  mmio.clear_faults();

  // Shared I/O is read-write.
  const u32 shared =
      pqfw::abi::hal_regs::kSharedIoWindowOffset + pqfw::abi::hal_regs::kSharedIoData;
  PQFW_CHECK(mmio.write32(shared, 0xCAFEBABEU).is_ok());
  PQFW_CHECK(mmio.read32(shared).value() == 0xCAFEBABEU);

  // Word-wise byte access is little-endian in the register model.
  const std::array<u8, 4> bytes{1U, 2U, 3U, 4U};
  PQFW_CHECK(mmio.write_bytes(shared, ConstByteSpan(bytes.data(), bytes.size())).is_ok());
  PQFW_CHECK(mmio.read32(shared).value() == 0x04030201U);
  std::array<u8, 4> readback{};
  PQFW_CHECK(mmio.read_bytes(shared, ByteSpan(readback.data(), readback.size())).is_ok());
  PQFW_CHECK(readback == bytes);

  // Byte access requires word alignment and word-multiple length.
  PQFW_CHECK(mmio.read_bytes(1U, ByteSpan(readback.data(), readback.size())).is_err());
  PQFW_CHECK(mmio.read_bytes(shared, ByteSpan(readback.data(), 3U)).is_err());
}

void test_mmio_otp_oneway() {
  SimMmio mmio;
  const u32 otp = SimMmio::otp_absolute();
  PQFW_CHECK(mmio.write32(otp, 0x0FU).is_ok());
  PQFW_CHECK(mmio.read32(otp).value() == 0x0FU);
  PQFW_CHECK(mmio.write32(otp, 0xF0U).is_ok());
  PQFW_CHECK(mmio.read32(otp).value() == 0xFFU);
  // Writing zero cannot clear bits.
  PQFW_CHECK(mmio.write32(otp, 0x00U).is_ok());
  PQFW_CHECK(mmio.read32(otp).value() == 0xFFU);
  // A different OTP word is independent.
  PQFW_CHECK(mmio.write32(otp + 4U, 0x1U).is_ok());
  PQFW_CHECK(mmio.read32(otp + 4U).value() == 0x1U);
}

void test_mmio_key_vault_zeroize() {
  SimMmio mmio;
  const u32 data =
      SimMmio::key_vault_absolute(pqfw::abi::hal_regs::kKeyVaultData);
  for (u32 word = 0U; word < 8U; ++word) {
    PQFW_CHECK(mmio.write32(data, 0x1000U + word).is_ok());
  }
  PQFW_CHECK(mmio
                 .write32(SimMmio::key_vault_absolute(
                              pqfw::abi::hal_regs::kKeyVaultIndex),
                          0U)
                 .is_ok());
  PQFW_CHECK(!mmio.key_committed(0U));
  PQFW_CHECK(mmio
                 .write32(SimMmio::key_vault_absolute(
                              pqfw::abi::hal_regs::kKeyVaultCommit),
                          1U)
                 .is_ok());
  PQFW_CHECK(mmio.key_committed(0U));
  PQFW_CHECK(mmio.key_word(0U, 0U) == 0x1000U);
  PQFW_CHECK(mmio.key_word(0U, 7U) == 0x1007U);

  PQFW_CHECK(!mmio.zeroize_requested());
  PQFW_CHECK(mmio
                 .write32(SimMmio::key_vault_absolute(
                              pqfw::abi::hal_regs::kKeyVaultZeroize),
                          pqfw::abi::hal_regs::kKeyVaultZeroizeStrobe)
                 .is_ok());
  PQFW_CHECK(mmio.zeroize_requested());
  PQFW_CHECK(!mmio.key_committed(0U));
  PQFW_CHECK(mmio.key_word(0U, 0U) == 0U);
  PQFW_CHECK(mmio.key_word(0U, 7U) == 0U);
}

void test_mmio_security_registers() {
  namespace regs = pqfw::abi::hal_regs;
  SimMmio mmio;
  const u32 tamper = SimMmio::csr_absolute(regs::kTamperStatus);
  const u32 zeroize = SimMmio::csr_absolute(regs::kZeroizeTrigger);

  PQFW_CHECK(mmio.read32(tamper).value() == 0U);
  mmio.raise_tamper(regs::kTamperMesh | regs::kTamperClock);
  PQFW_CHECK(mmio.read32(tamper).value() == (regs::kTamperMesh | regs::kTamperClock));
  // W1C clears only the bits written as one.
  PQFW_CHECK(mmio.write32(tamper, regs::kTamperMesh).is_ok());
  PQFW_CHECK(mmio.read32(tamper).value() == regs::kTamperClock);
  // Bits outside the implemented mask are ignored.
  PQFW_CHECK(mmio.write32(tamper, 0xFFFF0000U).is_ok());
  PQFW_CHECK(mmio.read32(tamper).value() == regs::kTamperClock);
  PQFW_CHECK(mmio.write32(tamper, regs::kTamperClock).is_ok());
  PQFW_CHECK(mmio.read32(tamper).value() == 0U);
  // Sources outside the mask never latch.
  mmio.raise_tamper(0xFFFF0000U);
  PQFW_CHECK(mmio.read32(tamper).value() == 0U);

  // Zeroize trigger is write-only and magic-strobed.
  PQFW_CHECK(mmio.read32(zeroize).value() == 0U);
  PQFW_CHECK(mmio.zeroize_strobes() == 0U);
  PQFW_CHECK(mmio.write32(zeroize, 0x12345678U).is_ok());
  PQFW_CHECK(mmio.zeroize_strobes() == 0U);
  PQFW_CHECK(!mmio.zeroize_requested());
  PQFW_CHECK(mmio.write32(zeroize, regs::kZeroizeTriggerMagic).is_ok());
  PQFW_CHECK(mmio.zeroize_strobes() == 1U);
  PQFW_CHECK(mmio.zeroize_requested());
  PQFW_CHECK(mmio.read32(zeroize).value() == 0U);
}

void test_mmio_watchdog_window() {
  namespace regs = pqfw::abi::hal_regs;
  SimMmio mmio;
  const u32 kick = SimMmio::csr_absolute(regs::kWatchdogKick);

  // Closed window: too early.
  PQFW_CHECK(mmio.write32(kick, regs::kWatchdogKickSeq0).error() ==
             pqfw::Error::kInvalidState);
  PQFW_CHECK(mmio.watchdog_violations() == 1U);
  mmio.tick(regs::kWatchdogMinTicks);
  // Wrong half of the alternating sequence.
  PQFW_CHECK(mmio.write32(kick, regs::kWatchdogKickSeq1).error() ==
             pqfw::Error::kInvalidArgument);
  PQFW_CHECK(mmio.write32(kick, regs::kWatchdogKickSeq0).is_ok());
  PQFW_CHECK(mmio.watchdog_kicks() == 1U);
  PQFW_CHECK(mmio.watchdog_elapsed() == 0U);
  mmio.tick(regs::kWatchdogMinTicks);
  PQFW_CHECK(mmio.write32(kick, regs::kWatchdogKickSeq1).is_ok());
  PQFW_CHECK(mmio.watchdog_kicks() == 2U);
  // Write-only: a read is zero.
  PQFW_CHECK(mmio.read32(kick).value() == 0U);
  // Expiry, then every kick is refused.
  mmio.tick(regs::kWatchdogTimeoutTicks);
  PQFW_CHECK(mmio.watchdog_expired());
  PQFW_CHECK(mmio.write32(kick, regs::kWatchdogKickSeq0).error() ==
             pqfw::Error::kTimeout);
}

void test_mmio_fault_inject_policy() {
  namespace regs = pqfw::abi::hal_regs;
  const u32 diag = SimMmio::csr_absolute(regs::kFaultInjectDiag);

  // Production lock refuses everything, including the unlock magic.
  SimMmio production;
  production.set_production_locked(true);
  PQFW_CHECK(production.write32(diag, regs::kFaultInjectUnlockMagic).error() ==
             pqfw::Error::kPolicyDenied);
  PQFW_CHECK(!production.fault_injection_armed());
  PQFW_CHECK(production.read32(diag).value() == 0U);

  SimMmio dev;
  dev.set_production_locked(false);
  PQFW_CHECK(dev.write32(diag, 0x1234U).error() == pqfw::Error::kPolicyDenied);
  PQFW_CHECK(!dev.fault_injection_armed());
  PQFW_CHECK(dev.write32(diag, regs::kFaultInjectUnlockMagic).is_ok());
  PQFW_CHECK(dev.fault_injection_armed());
  PQFW_CHECK(dev.write32(diag, regs::kFaultInjectState).is_ok());
  PQFW_CHECK(dev.fault_injection_latch() == regs::kFaultInjectState);
  PQFW_CHECK(dev.read32(diag).value() == regs::kFaultInjectState);
  // Injected tamper and zeroize bits have their real side effects.
  PQFW_CHECK(dev.write32(diag, regs::kFaultInjectTamper).is_ok());
  PQFW_CHECK((dev.tamper_status() & regs::kTamperSoftware) != 0U);
  PQFW_CHECK(dev.write32(diag, regs::kFaultInjectZeroize).is_ok());
  PQFW_CHECK(dev.zeroize_requested());
  // Once the production fuse is emulated as blown, further writes stop.
  dev.set_production_locked(true);
  PQFW_CHECK(dev.write32(diag, regs::kFaultInjectState).error() ==
             pqfw::Error::kPolicyDenied);
}

void test_mmio_doorbell_notifications() {
  namespace regs = pqfw::abi::hal_regs;
  SimMmio mmio;
  u32 value = 0U;

  // H2D head: host writes, device consumes.
  const u32 h2d_head = SimMmio::csr_absolute(regs::kH2dHeadDoorbell);
  const u32 h2d_tail = SimMmio::csr_absolute(regs::kH2dTailDoorbell);
  PQFW_CHECK(!mmio.device_take_h2d_head(value));
  PQFW_CHECK(mmio.write32(h2d_head, 3U).is_ok());
  PQFW_CHECK(mmio.device_take_h2d_head(value));
  PQFW_CHECK(value == 3U);
  PQFW_CHECK(!mmio.device_take_h2d_head(value));
  // Republishing the same value is still a new event.
  PQFW_CHECK(mmio.write32(h2d_head, 3U).is_ok());
  PQFW_CHECK(mmio.device_take_h2d_head(value));
  // The device owns the H2D tail; the host may not write it.
  PQFW_CHECK(mmio.write32(h2d_tail, 1U).error() == pqfw::Error::kPolicyDenied);
  PQFW_CHECK(mmio.device_write_h2d_tail(4U).is_ok());
  PQFW_CHECK(mmio.host_take_h2d_tail(value));
  PQFW_CHECK(value == 4U);
  PQFW_CHECK(!mmio.host_take_h2d_tail(value));

  // D2H head: device writes, host consumes; the host may not write it.
  const u32 d2h_head = SimMmio::mailbox_absolute(regs::kD2hHeadDoorbell);
  const u32 d2h_tail = SimMmio::mailbox_absolute(regs::kD2hTailDoorbell);
  PQFW_CHECK(mmio.write32(d2h_head, 1U).error() == pqfw::Error::kPolicyDenied);
  PQFW_CHECK(mmio.device_write_d2h_head(5U).is_ok());
  PQFW_CHECK(mmio.host_take_d2h_head(value));
  PQFW_CHECK(value == 5U);

  // D2H tail: host writes, device consumes.
  PQFW_CHECK(mmio.write32(d2h_tail, 6U).is_ok());
  PQFW_CHECK(mmio.device_take_d2h_tail(value));
  PQFW_CHECK(value == 6U);

  // Both sides can read a published doorbell.
  PQFW_CHECK(mmio.read32(h2d_tail).value() == 4U);
  PQFW_CHECK(mmio.read32(d2h_tail).value() == 6U);
}
