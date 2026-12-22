#include <cstdint>

#include "pqfirmware/accelerator.hpp"
#include "pqfirmware/command_router.hpp"
#include "pqfirmware/descriptor.hpp"
#include "pqfirmware/hal.hpp"
#include "pqfirmware/register_map.hpp"
#include "pqfirmware/ring.hpp"
#include "test_support.hpp"

namespace {

using pqfirmware::CommandRouter;
using pqfirmware::Completion;
using pqfirmware::Descriptor;
using pqfirmware::D2hRing;
using pqfirmware::H2dRing;
using pqfirmware::KernelEngine;
using pqfirmware::Opcode;
using pqfirmware::Register;
using pqfirmware::RingResult;
using pqfirmware::SimulatedHal;
using pqfirmware::is_ok;
using pqfirmware::kFlagIrq;
using pqfirmware::kFlagLast;

using Outcome = CommandRouter::Outcome;

struct Fixture {
  SimulatedHal hal;
  H2dRing h2d;
  D2hRing d2h;
  CommandRouter router;

  Fixture() noexcept
      : hal(),
        h2d(hal.h2d_slot_storage()),
        d2h(hal.d2h_slot_storage()),
        router(hal, h2d, d2h) {}
};

Descriptor request(std::uint32_t sequence,
                   std::uint16_t flags = 0U,
                   std::uint32_t input_addr = 0x100U,
                   std::uint32_t input_len = 8U,
                   std::uint32_t output_addr = 0x200U,
                   std::uint32_t output_len = 8U) {
  Descriptor descriptor{};
  descriptor.sequence = sequence;
  descriptor.opcode = static_cast<std::uint16_t>(Opcode::kSha3_256);
  descriptor.flags = flags;
  descriptor.input_len = input_len;
  descriptor.output_len = output_len;
  descriptor.input_addr = input_addr;
  descriptor.output_addr = output_addr;
  return descriptor;
}

}  // namespace

void test_end_to_end_request_response() {
  Fixture fixture;
  const std::uint32_t input0 = 0x11223344U;
  const std::uint32_t input1 = 0x55667788U;
  CHECK(is_ok(fixture.hal.write_shared_io(0x100U, input0)));
  CHECK(is_ok(fixture.hal.write_shared_io(0x104U, input1)));

  CHECK(fixture.h2d.push(request(1U, kFlagLast, 0x100U, 8U, 0x200U, 8U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);

  Completion completion{};
  CHECK(fixture.d2h.pop(completion) == RingResult::kOk);
  CHECK(completion.sequence == 1U);
  CHECK(completion.status == 0);
  CHECK(completion.output_len == 8U);
  CHECK(completion.reserved == 0U);

  std::uint32_t output0 = 0U;
  std::uint32_t output1 = 0U;
  CHECK(is_ok(fixture.hal.read_shared_io(0x200U, output0)));
  CHECK(is_ok(fixture.hal.read_shared_io(0x204U, output1)));
  CHECK(output0 == KernelEngine::transform(Opcode::kSha3_256, input0));
  CHECK(output1 == KernelEngine::transform(Opcode::kSha3_256, input1));

  // Inputs are untouched; the engine only writes its output range.
  std::uint32_t unchanged = 0U;
  CHECK(is_ok(fixture.hal.read_shared_io(0x100U, unchanged)));
  CHECK(unchanged == input0);
}

void test_end_to_end_irq() {
  Fixture fixture;
  std::uint32_t irq = 0U;
  CHECK(is_ok(fixture.hal.read_register(Register::kCsrIrq, irq)));
  CHECK(irq == 0U);

  CHECK(fixture.h2d.push(request(1U, kFlagIrq)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
  CHECK(is_ok(fixture.hal.read_register(Register::kCsrIrq, irq)));
  CHECK((irq & pqfirmware::hal_regs::kIrqDone) != 0U);

  // Write-one-to-clear, then a descriptor without IRQ leaves it clear.
  CHECK(is_ok(fixture.hal.write_register(Register::kCsrIrq, pqfirmware::hal_regs::kIrqDone)));
  CHECK(fixture.h2d.push(request(2U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
  CHECK(is_ok(fixture.hal.read_register(Register::kCsrIrq, irq)));
  CHECK(irq == 0U);
}
