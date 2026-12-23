// Firmware <-> RTL co-simulation through hal::IMmio.
//
// The default host test binary does not link the Verilated CSR model: this
// test then proves the adapter fails closed (no fabricated register value).
// The `test-verilator-cosim` target links PQCore's Verilated pqforge_csr model
// and the same test drives the real RTL: VERSION, a RW register, the W1C
// tamper latch, the zeroize magic strobe and the H2D ring doorbells.

#include <array>

#include "pqfw/abi/pqforge_hal_regs.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/accelerator.hpp"
#include "sim_host/sim_verilator_mmio.hpp"
#include "test_support.hpp"

namespace {

using pqfw::Error;
using pqfw::Result;
using pqfw::u32;
using pqfw::bsp::VerilatorCsrMmio;
namespace regs = pqfw::abi::hal_regs;

void test_fail_closed_without_model() {
  VerilatorCsrMmio mmio;
  PQFW_CHECK(mmio.window_bytes() == VerilatorCsrMmio::kCsrWindowBytes);
  // Structural checks are enforced before the model is consulted.
  PQFW_CHECK(mmio.read32(1U).error() == Error::kInvalidArgument);
  PQFW_CHECK(mmio.read32(0x1000U).error() == Error::kOutOfRange);
#if defined(PQFW_HAVE_VERILATOR_CSR)
  // The cosim build links the model; the same suite must still run.
  PQFW_CHECK(VerilatorCsrMmio::model_linked());
#else
  PQFW_CHECK(!VerilatorCsrMmio::model_linked());
  // Every access is refused; a missing model never turns into a fake read.
  PQFW_CHECK(mmio.read32(regs::kCsrVersion).error() == Error::kUnsupported);
  PQFW_CHECK(mmio.write32(regs::kCsrCommand, 1U).error() == Error::kUnsupported);
#endif
}

#if defined(PQFW_HAVE_VERILATOR_CSR)

void test_live_model() {
  VerilatorCsrMmio mmio;
  PQFW_CHECK(VerilatorCsrMmio::model_linked());

  // VERSION: hardware id 0x5046 in the upper half, ABI 1 in the lower.
  const Result<u32> version = mmio.read32(regs::kCsrVersion);
  PQFW_CHECK(version.is_ok());
  if (version.is_ok()) {
    PQFW_CHECK((version.value() >> 16U) == regs::kHardwareId);
    PQFW_CHECK((version.value() & 0xFFFFU) == regs::kAbiVersion);
    PQFW_CHECK(version.value() == pqfw::abi::kVersionValue);
  }

  // RW register: COMMAND writes and reads back.
  PQFW_CHECK(mmio.write32(regs::kCsrCommand, 0x11223344U).is_ok());
  const Result<u32> command = mmio.read32(regs::kCsrCommand);
  PQFW_CHECK(command.is_ok() && command.value() == 0x11223344U);

  // VERSION is read-only.
  PQFW_CHECK(mmio.write32(regs::kCsrVersion, 0xDEADBEEFU).is_ok());
  const Result<u32> version_again = mmio.read32(regs::kCsrVersion);
  PQFW_CHECK(version_again.is_ok() &&
             version_again.value() == pqfw::abi::kVersionValue);

  // W1C tamper: a live source sets the bit, software clears it by writing one.
  mmio.set_tamper_sources(regs::kTamperVoltage);
  const Result<u32> tamper = mmio.read32(regs::kTamperStatus);
  PQFW_CHECK(tamper.is_ok() &&
             (tamper.value() & regs::kTamperVoltage) != 0U);
  mmio.set_tamper_sources(0U);
  PQFW_CHECK(mmio.write32(regs::kTamperStatus, regs::kTamperVoltage).is_ok());
  const Result<u32> cleared = mmio.read32(regs::kTamperStatus);
  PQFW_CHECK(cleared.is_ok() &&
             (cleared.value() & regs::kTamperVoltage) == 0U);

  // Zeroize: a non-magic write is ignored, the magic write strobes for one
  // cycle and clears the register state.
  PQFW_CHECK(mmio.write32(regs::kCsrSequence, 9U).is_ok());
  PQFW_CHECK(mmio.write32(regs::kZeroizeTrigger, 0x12345678U).is_ok());
  PQFW_CHECK(mmio.last_zeroize_strobe() == 0U);
  const Result<u32> sequence = mmio.read32(regs::kCsrSequence);
  PQFW_CHECK(sequence.is_ok() && sequence.value() == 9U);

  PQFW_CHECK(mmio.write32(regs::kZeroizeTrigger,
                          regs::kZeroizeTriggerMagic).is_ok());
  PQFW_CHECK(mmio.last_zeroize_strobe() == 1U);
  const Result<u32> zeroed = mmio.read32(regs::kCsrSequence);
  PQFW_CHECK(zeroed.is_ok() && zeroed.value() == 0U);

  // Ring doorbells: the register readback and the RTL output agree.
  PQFW_CHECK(mmio.write32(regs::kH2dHeadDoorbell, 3U).is_ok());
  PQFW_CHECK(mmio.write32(regs::kH2dTailDoorbell, 1U).is_ok());
  PQFW_CHECK(mmio.h2d_head_doorbell() == 3U);
  PQFW_CHECK(mmio.h2d_tail_doorbell() == 1U);
  const Result<u32> head = mmio.read32(regs::kH2dHeadDoorbell);
  const Result<u32> tail = mmio.read32(regs::kH2dTailDoorbell);
  PQFW_CHECK(head.is_ok() && head.value() == 3U);
  PQFW_CHECK(tail.is_ok() && tail.value() == 1U);

  // Byte access goes through the same word transport.
  std::array<pqfw::u8, 4U> bytes{0x44U, 0x33U, 0x22U, 0x11U};
  const Result<void> written =
      mmio.write_bytes(regs::kCsrCommand, pqfw::ConstByteSpan(bytes.data(), bytes.size()));
  PQFW_CHECK(written.is_ok());
  const Result<u32> word = mmio.read32(regs::kCsrCommand);
  PQFW_CHECK(word.is_ok() && word.value() == 0x11223344U);
  std::array<pqfw::u8, 4U> back{};
  PQFW_CHECK(mmio
                 .read_bytes(regs::kCsrCommand,
                             pqfw::ByteSpan(back.data(), back.size()))
                 .is_ok());
  PQFW_CHECK(back == bytes);

  // An unmapped CSR word reads as zero from the RTL, not as an error.
  const Result<u32> unmapped = mmio.read32(0x040U);
  PQFW_CHECK(unmapped.is_ok() && unmapped.value() == 0U);

  // Offsets outside the CSR window are refused, never answered.
  PQFW_CHECK(mmio.read32(0x1000U).error() == Error::kOutOfRange);
  PQFW_CHECK(mmio.read32(2U).error() == Error::kInvalidArgument);

  // The HAL doorbell abstraction drives the same RTL-backed MMIO.
  pqfw::hal::MmioDoorbell head_doorbell(mmio, regs::kH2dHeadDoorbell);
  PQFW_CHECK(head_doorbell.write(7U).is_ok());
  PQFW_CHECK(mmio.h2d_head_doorbell() == 7U);
  const Result<u32> head_value = head_doorbell.read();
  PQFW_CHECK(head_value.is_ok() && head_value.value() == 7U);
}

#endif

}  // namespace

void test_verilator_cosim() {
  test_fail_closed_without_model();
#if defined(PQFW_HAVE_VERILATOR_CSR)
  test_live_model();
#endif
}
