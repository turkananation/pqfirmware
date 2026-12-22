#include <cstdint>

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
using pqfirmware::FaultCode;
using pqfirmware::H2dRing;
using pqfirmware::Opcode;
using pqfirmware::Register;
using pqfirmware::RingResult;
using pqfirmware::SimulatedHal;
using pqfirmware::Status;
using pqfirmware::has_fault;
using pqfirmware::is_ok;
using pqfirmware::kH2dRingAbsoluteOffset;

using Outcome = CommandRouter::Outcome;

// Declaration order is also construction order: the rings alias the HAL
// window, and the router references both.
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

Descriptor request(std::uint32_t sequence, Opcode opcode = Opcode::kSha3_256) {
  Descriptor descriptor{};
  descriptor.sequence = sequence;
  descriptor.opcode = static_cast<std::uint16_t>(opcode);
  descriptor.flags = 0U;
  descriptor.input_len = 8U;
  descriptor.output_len = 8U;
  // The first 16 shared-I/O bytes are the DATA/LENGTH/STATUS/CAPACITY
  // registers; payload lives above them.
  descriptor.input_addr = 0x100U;
  descriptor.output_addr = 0x200U;
  return descriptor;
}

void recover_from_fault(Fixture& fixture) {
  CHECK(is_ok(fixture.hal.write_register(Register::kKeyVaultZeroize,
                                        pqfirmware::hal_regs::kKeyVaultZeroizeStrobe)));
  CHECK(fixture.router.poll_one() == Outcome::kZeroized);
  CHECK(is_ok(fixture.hal.clear_fault()));
}

}  // namespace

void test_router_replay_rejection() {
  Fixture fixture;
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
  Completion completion{};
  CHECK(fixture.d2h.pop(completion) == RingResult::kOk);
  CHECK(completion.sequence == 1U);
  CHECK(completion.status == 0);
  CHECK(completion.output_len == 8U);

  // Replaying an accepted sequence is a protocol violation and latches a fault.
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kRejectedSequence);
  CHECK(fixture.router.replay_count() == 1U);
  CHECK(has_fault(fixture.hal.fault(), FaultCode::kDescriptorSequence));
  CHECK(fixture.router.poll_one() == Outcome::kFaulted);

  recover_from_fault(fixture);
  CHECK(fixture.router.last_sequence() == 0U);
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
}

void test_router_gap_rejection() {
  Fixture fixture;
  CHECK(fixture.h2d.push(request(2U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kRejectedSequence);
  CHECK(fixture.router.gap_count() == 1U);
  CHECK(fixture.hal.fault() == 0U);  // a gap is not latched as a fault

  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
  CHECK(fixture.router.last_sequence() == 1U);
}

void test_router_crc_fault_sticky() {
  Fixture fixture;
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  // Torn write in the queued slot: input_len word flips.
  CHECK(is_ok(fixture.hal.write32(kH2dRingAbsoluteOffset + 8U, 0xDEADBEEFU)));

  CHECK(fixture.router.poll_one() == Outcome::kRejectedCrc);
  CHECK(has_fault(fixture.hal.fault(), FaultCode::kDescriptorCrc));
  CHECK(fixture.h2d.empty());  // corrupt slot discarded, ring not wedged

  // Sticky: a valid descriptor is refused while the fault is latched.
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kFaulted);
  CHECK(fixture.h2d.size() == 1U);

  recover_from_fault(fixture);
  // Zeroize discarded the queued descriptor.
  CHECK(fixture.h2d.empty());
  CHECK(fixture.router.poll_one() == Outcome::kIdle);
}

void test_router_zeroize_path() {
  Fixture fixture;
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);

  CHECK(fixture.h2d.push(request(2U)) == RingResult::kOk);
  CHECK(is_ok(fixture.hal.write_register(Register::kCsrCtrl,
                                        pqfirmware::hal_regs::kCtrlZeroize)));
  CHECK(fixture.router.poll_one() == Outcome::kZeroized);
  CHECK(fixture.h2d.empty());
  CHECK(fixture.router.last_sequence() == 0U);
  CHECK(fixture.hal.key_vault_zeroize_requested());

  // Sequence window restarts after zeroization.
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
}

void test_router_backpressure() {
  Fixture fixture;
  // NOLINTNEXTLINE(bugprone-infinite-loop): bound is the fixed ring capacity.
  for (std::uint32_t sequence = 1U; sequence <= D2hRing::capacity(); ++sequence) {
    CHECK(fixture.h2d.push(request(sequence)) == RingResult::kOk);
    CHECK(fixture.router.poll_one() == Outcome::kCompleted);
  }
  CHECK(fixture.d2h.full());

  CHECK(fixture.h2d.push(request(64U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kBackpressure);
  CHECK(fixture.h2d.size() == 1U);  // not consumed

  Completion completion{};
  CHECK(fixture.d2h.pop(completion) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
  CHECK(fixture.h2d.empty());
}

void test_router_field_rejection() {
  Fixture fixture;
  Descriptor descriptor = request(1U);
  descriptor.reserved = 1U;
  CHECK(fixture.h2d.push(descriptor) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompletedError);

  Completion completion{};
  CHECK(fixture.d2h.pop(completion) == RingResult::kOk);
  CHECK(completion.sequence == 1U);
  CHECK(completion.status == static_cast<std::int32_t>(Status::kInvalidArgument));
  CHECK(completion.output_len == 0U);
  CHECK(fixture.router.rejected_count() == 1U);
  CHECK(fixture.router.last_sequence() == 1U);

  // The sequence was consumed, so the next request continues cleanly.
  CHECK(fixture.h2d.push(request(2U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);
}

void test_router_bounded_poll() {
  Fixture fixture;
  // NOLINTNEXTLINE(bugprone-infinite-loop): fixed five-iteration bound.
  for (std::uint32_t sequence = 1U; sequence <= 5U; ++sequence) {
    CHECK(fixture.h2d.push(request(sequence)) == RingResult::kOk);
  }
  CHECK(fixture.router.poll(3U) == 3U);
  CHECK(fixture.d2h.size() == 3U);
  CHECK(fixture.router.poll(10U) == 2U);
  CHECK(fixture.d2h.size() == 5U);
  CHECK(fixture.router.poll(10U) == 0U);
}

void test_router_watchdog() {
  Fixture fixture;
  fixture.router.arm_watchdog(1U);
  CHECK(fixture.h2d.push(request(1U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kCompleted);

  CHECK(fixture.h2d.push(request(2U)) == RingResult::kOk);
  CHECK(fixture.router.poll_one() == Outcome::kFaulted);
  CHECK(fixture.router.watchdog_expired());
  CHECK(has_fault(fixture.hal.fault(), FaultCode::kWatchdog));
  CHECK(fixture.h2d.size() == 1U);  // refused before consumption
}
