#include <array>
#include <cstdint>

#include "pqfirmware/fault.hpp"
#include "pqfirmware/hal.hpp"
#include "pqfirmware/register_map.hpp"
#include "test_support.hpp"

namespace {

using pqfirmware::FaultCode;
using pqfirmware::Register;
using pqfirmware::SimulatedHal;
using pqfirmware::Status;
namespace hal_regs = pqfirmware::hal_regs;

using pqfirmware::has_fault;
using pqfirmware::is_ok;
using pqfirmware::kD2hRingAbsoluteOffset;
using pqfirmware::kH2dRingAbsoluteOffset;
using pqfirmware::kMailboxPayloadAbsoluteOffset;
using pqfirmware::kOtpAbsoluteOffset;
using pqfirmware::kVersionValue;
using pqfirmware::offset_of;

}  // namespace

void test_register_identity() {
  CHECK(kVersionValue == 0x50460001U);
  CHECK(hal_regs::kHardwareId == 0x5046U);
  CHECK(hal_regs::kAbiVersion == 1U);
  CHECK(hal_regs::kReservedMagicValue == 0x50460010U);

  CHECK(offset_of(Register::kCsrCtrl) == 0x000U);
  CHECK(offset_of(Register::kCsrVersion) == 0x0FCU);
  CHECK(offset_of(Register::kMailboxCommand) == 0x1000U);
  CHECK(offset_of(Register::kMailboxDepth) == 0x100CU);
  CHECK(offset_of(Register::kSharedIoData) == 0x6000U);
  CHECK(offset_of(Register::kSharedIoCapacity) == 0x600CU);
  CHECK(offset_of(Register::kKeyVaultZeroize) == 0xE010U);
  CHECK(offset_of(Register::kReservedScratch) == 0xF000U);
  CHECK(offset_of(Register::kReservedMagic) == 0xF004U);

  CHECK(kH2dRingAbsoluteOffset == 0x0800U);
  CHECK(kD2hRingAbsoluteOffset == 0x1800U);
  CHECK(kMailboxPayloadAbsoluteOffset == 0x1100U);
  CHECK(kOtpAbsoluteOffset == 0xF800U);
  // OTP is outside the mailbox window.
  CHECK(kOtpAbsoluteOffset >= (hal_regs::kMailboxWindowOffset + hal_regs::kMailboxWindowBytes));
  CHECK(SimulatedHal::kWindowBytes == 0x10000U);
  CHECK(SimulatedHal::kWindowWords == 0x4000U);
}

void test_register_bounds() {
  SimulatedHal hal;
  std::uint32_t value = 0U;
  CHECK(hal.read32(0x0000U, value) == Status::kOk);
  CHECK(hal.read32(0xFFFCU, value) == Status::kOk);
  CHECK(hal.read32(0x10000U, value) == Status::kOutOfRange);
  CHECK(hal.read32(0xFFFFFFFCU, value) == Status::kOutOfRange);
  CHECK(hal.read32(0x0002U, value) == Status::kInvalidArgument);
  CHECK(hal.read32(0xFFFFU, value) == Status::kInvalidArgument);
  CHECK(hal.write32(0x10000U, 1U) == Status::kOutOfRange);
  CHECK(hal.write32(0x0001U, 1U) == Status::kInvalidArgument);

  CHECK(hal.read_register(static_cast<Register>(0x0002U), value) ==
        Status::kInvalidArgument);
  CHECK(hal.read_register(static_cast<Register>(0x10000U), value) ==
        Status::kOutOfRange);
}

void test_register_access_policy() {
  SimulatedHal hal;
  std::uint32_t value = 0U;

  CHECK(is_ok(hal.read_register(Register::kCsrVersion, value)));
  CHECK(value == kVersionValue);
  CHECK(hal.write_register(Register::kCsrVersion, 0U) == Status::kInvalidArgument);

  CHECK(is_ok(hal.read_register(Register::kReservedMagic, value)));
  CHECK(value == hal_regs::kReservedMagicValue);
  CHECK(hal.write_register(Register::kReservedMagic, 0U) == Status::kInvalidArgument);

  CHECK(is_ok(hal.write_register(Register::kReservedScratch, 0xA5A5U)));
  CHECK(is_ok(hal.read_register(Register::kReservedScratch, value)));
  CHECK(value == 0xA5A5U);

  CHECK(is_ok(hal.read_register(Register::kCsrStatus, value)));
  CHECK((value & hal_regs::kStatusReady) != 0U);
  CHECK(hal.write_register(Register::kCsrStatus, 0U) == Status::kInvalidArgument);

  CHECK(is_ok(hal.read_register(Register::kSharedIoCapacity, value)));
  CHECK(value == hal_regs::kSharedIoBytes);
  CHECK(hal.write_register(Register::kSharedIoCapacity, 0U) == Status::kInvalidArgument);

  CHECK(is_ok(hal.read_register(Register::kMailboxDepth, value)));
  CHECK(value == 1U);
  CHECK(hal.write_register(Register::kMailboxDepth, 0U) == Status::kInvalidArgument);

  CHECK(is_ok(hal.write_register(Register::kMailboxCommand, 0x1234U)));
  CHECK(is_ok(hal.read_register(Register::kMailboxCommand, value)));
  CHECK(value == 0x1234U);

  // Mailbox payload and shared I/O are byte-addressed memory regions.
  CHECK(is_ok(hal.write32(kMailboxPayloadAbsoluteOffset, 0xCAFEU)));
  CHECK(is_ok(hal.read32(kMailboxPayloadAbsoluteOffset, value)));
  CHECK(value == 0xCAFEU);

  CHECK(is_ok(hal.write_shared_io(0U, 0x11223344U)));
  CHECK(is_ok(hal.read_shared_io(0U, value)));
  CHECK(value == 0x11223344U);
  CHECK(hal.read_shared_io(0x8000U, value) == Status::kOutOfRange);
  CHECK(hal.read_shared_io(2U, value) == Status::kInvalidArgument);
  CHECK(hal.write_shared_io(0x8000U, 0U) == Status::kOutOfRange);

  // Interrupt-pending is write-one-to-clear.
  hal.raise_irq(hal_regs::kIrqDone | hal_regs::kIrqMailbox);
  CHECK(is_ok(hal.read_register(Register::kCsrIrq, value)));
  CHECK(value == (hal_regs::kIrqDone | hal_regs::kIrqMailbox));
  CHECK(is_ok(hal.write_register(Register::kCsrIrq, hal_regs::kIrqDone)));
  CHECK(is_ok(hal.read_register(Register::kCsrIrq, value)));
  CHECK(value == hal_regs::kIrqMailbox);
}

void test_key_vault_paths() {
  SimulatedHal hal;
  std::uint32_t value = 0U;

  CHECK(is_ok(hal.write_register(Register::kKeyVaultIndex, 0U)));
  for (std::uint32_t word = 0U; word < SimulatedHal::kKeyWords; ++word) {
    CHECK(is_ok(hal.write_register(Register::kKeyVaultData, word + 1U)));
  }
  CHECK(is_ok(hal.write_register(Register::kKeyVaultCommit, 1U)));
  CHECK(is_ok(hal.read_register(Register::kKeyVaultStatus, value)));
  CHECK((value & hal_regs::kKeyVaultStatusCommitted) != 0U);

  // Write-only registers cannot be read back.
  CHECK(hal.read_register(Register::kKeyVaultData, value) == Status::kInvalidArgument);
  CHECK(hal.read_register(Register::kKeyVaultCommit, value) == Status::kInvalidArgument);
  CHECK(hal.read_register(Register::kKeyVaultZeroize, value) == Status::kInvalidArgument);

  // Index is bounded and a commit without a full key is refused.
  CHECK(hal.write_register(Register::kKeyVaultIndex, SimulatedHal::kKeySlots) ==
        Status::kOutOfRange);
  CHECK(is_ok(hal.write_register(Register::kKeyVaultIndex, 1U)));
  CHECK(hal.write_register(Register::kKeyVaultCommit, 1U) == Status::kInvalidState);
  CHECK(hal.write_register(Register::kKeyVaultCommit, 0U) == Status::kInvalidArgument);

  // Zeroize strobe: only the documented value is accepted.
  CHECK(hal.write_register(Register::kKeyVaultZeroize, 0U) == Status::kInvalidArgument);
  CHECK(is_ok(hal.write_register(Register::kKeyVaultZeroize,
                                 hal_regs::kKeyVaultZeroizeStrobe)));
  CHECK(hal.key_vault_zeroize_requested());
  CHECK(is_ok(hal.read_register(Register::kKeyVaultStatus, value)));
  CHECK((value & hal_regs::kKeyVaultStatusZeroized) != 0U);
  CHECK((value & hal_regs::kKeyVaultStatusCommitted) == 0U);

  std::array<std::uint32_t, SimulatedHal::kKeyWords> key{};
  key[0] = 0xDEADBEEFU;
  CHECK(is_ok(hal.load_key(2U, key)));
  CHECK(hal.load_key(SimulatedHal::kKeySlots, key) == Status::kOutOfRange);
}

void test_otp_write_once() {
  SimulatedHal hal;
  std::uint32_t value = 0U;
  CHECK(is_ok(hal.write32(kOtpAbsoluteOffset, 0x0000000FU)));
  // A write that would clear a burned bit is refused and changes nothing.
  CHECK(hal.write32(kOtpAbsoluteOffset, 0x00000003U) == Status::kInvalidArgument);
  CHECK(is_ok(hal.read32(kOtpAbsoluteOffset, value)));
  CHECK(value == 0x0000000FU);
  // Programming more bits is allowed; read-modify-burn is the correct pattern.
  CHECK(is_ok(hal.write32(kOtpAbsoluteOffset, 0x0000001FU)));
  CHECK(is_ok(hal.read32(kOtpAbsoluteOffset, value)));
  CHECK(value == 0x0000001FU);
  // The last OTP word is inside the window too.
  CHECK(is_ok(hal.write32(kOtpAbsoluteOffset + hal_regs::kOtpBytes - 4U, 0x1U)));
}

void test_fault_latch_and_zeroize() {
  SimulatedHal hal;
  std::uint32_t value = 0U;

  hal.latch_fault(FaultCode::kTamper);
  hal.latch_fault(FaultCode::kDescriptorCrc);
  CHECK(has_fault(hal.fault(), FaultCode::kTamper));
  CHECK(has_fault(hal.fault(), FaultCode::kDescriptorCrc));
  CHECK(is_ok(hal.read_register(Register::kCsrStatus, value)));
  CHECK((value & hal_regs::kStatusFault) != 0U);

  // Sticky: clearing requires a zeroize request first.
  CHECK(hal.clear_fault() == Status::kInvalidState);
  CHECK(hal.fault() != 0U);
  CHECK(hal.write_register(Register::kCsrCtrl, hal_regs::kCtrlZeroize) == Status::kOk);
  CHECK(hal.consume_zeroize_strobe());
  CHECK(!hal.consume_zeroize_strobe());
  CHECK(is_ok(hal.clear_fault()));
  CHECK(hal.fault() == 0U);
  CHECK(is_ok(hal.read_register(Register::kCsrStatus, value)));
  CHECK((value & hal_regs::kStatusFault) == 0U);

  // Key loading is refused while a fault is latched; zeroize is not.
  hal.latch_fault(FaultCode::kWatchdog);
  CHECK(hal.write_register(Register::kKeyVaultData, 1U) == Status::kInvalidState);
  CHECK(is_ok(hal.write_register(Register::kKeyVaultZeroize,
                                 hal_regs::kKeyVaultZeroizeStrobe)));
  CHECK(is_ok(hal.clear_fault()));

  // Reset clears status and IRQ but never the sticky fault.
  hal.latch_fault(FaultCode::kBus);
  hal.raise_irq(hal_regs::kIrqFault);
  CHECK(is_ok(hal.write_register(Register::kCsrCtrl, hal_regs::kCtrlReset)));
  CHECK(is_ok(hal.read_register(Register::kCsrIrq, value)));
  CHECK(value == 0U);
  CHECK(has_fault(hal.fault(), FaultCode::kBus));
}
