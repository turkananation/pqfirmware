#include <array>
#include <cstdint>
#include <iostream>

#include "pqfirmware/accelerator.hpp"
#include "pqfirmware/descriptor.hpp"
#include "pqfirmware/hal.hpp"
#include "pqfirmware/ring.hpp"
#include "pqfirmware/status.hpp"

namespace {

int g_failures = 0;

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition)) {                                                        \
      std::cerr << "check failed: " #condition " at " << __FILE__ << ":"        \
                << __LINE__ << '\n';                                            \
      ++g_failures;                                                            \
    }                                                                          \
  } while (false)

using pqfirmware::Completion;
using pqfirmware::Descriptor;
using pqfirmware::Opcode;
using pqfirmware::Ring;
using pqfirmware::SimulatedAccelerator;
using pqfirmware::SimulatedHal;
using pqfirmware::Status;
using pqfirmware::is_ok;

Descriptor make_descriptor(std::uint32_t sequence, Opcode opcode) {
  Descriptor descriptor{};
  descriptor.sequence = sequence;
  descriptor.opcode = static_cast<std::uint16_t>(opcode);
  descriptor.input_len = 8U;
  descriptor.output_len = 8U;
  descriptor.input_addr = 0U;
  descriptor.output_addr = 8U;
  return descriptor;
}

void test_descriptor_layout() {
  CHECK(sizeof(Descriptor) == 32U);
  CHECK(sizeof(Completion) == 16U);
  CHECK(static_cast<std::int32_t>(Status::kOk) == 0);
  CHECK(static_cast<std::int32_t>(Status::kInvalidArgument) == -1);
  CHECK(static_cast<std::int32_t>(Status::kUnsupported) == -16);
}

void test_ring_fifo_and_bounds() {
  Ring<int, 3U> ring;
  int value = 0;
  CHECK(ring.empty());
  CHECK(ring.push(1));
  CHECK(ring.push(2));
  CHECK(ring.size() == 2U);
  CHECK(ring.pop(value));
  CHECK(value == 1);
  CHECK(ring.pop(value));
  CHECK(value == 2);
  CHECK(!ring.pop(value));
  CHECK(ring.push(3));
  CHECK(ring.push(4));
  CHECK(ring.push(5));
  CHECK(ring.full());
  CHECK(!ring.push(6));
  CHECK(ring.pop(value));
  CHECK(value == 3);
  CHECK(ring.pop(value));
  CHECK(value == 4);
  CHECK(ring.pop(value));
  CHECK(value == 5);
  CHECK(ring.empty());
  CHECK(ring.empty());
  CHECK(ring.push(7));
  ring.clear();
  CHECK(ring.empty());
}

void test_hal_register_bounds() {
  SimulatedHal hal;
  std::uint32_t value = 0U;
  CHECK(is_ok(hal.write_register(SimulatedHal::Register::kControl, 0x5AU)));
  CHECK(is_ok(hal.read_register(SimulatedHal::Register::kControl, value)));
  CHECK(value == 0x5AU);
  CHECK(hal.read_register(static_cast<SimulatedHal::Register>(3U), value) ==
        Status::kInvalidArgument);
  CHECK(hal.read_register(static_cast<SimulatedHal::Register>(4096U), value) ==
        Status::kOutOfRange);
}

void test_hal_fault_latch_and_zeroize_request() {
  SimulatedHal hal;
  hal.latch_fault(0x2U);
  CHECK(hal.fault() == 0x2U);
  CHECK(hal.write_register(SimulatedHal::Register::kControl, 0U) == Status::kInvalidState);
  CHECK(hal.clear_fault() == Status::kInvalidState);
  CHECK(hal.write_register(SimulatedHal::Register::kKeyVaultZeroize, 0U) ==
        Status::kInvalidArgument);
  CHECK(is_ok(hal.write_register(SimulatedHal::Register::kKeyVaultZeroize, 1U)));
  CHECK(hal.key_vault_zeroize_requested());
  CHECK(is_ok(hal.clear_fault()));
  CHECK(hal.fault() == 0U);
  CHECK(is_ok(hal.write_register(SimulatedHal::Register::kControl, 1U)));
}

void test_hal_key_vault_is_write_only() {
  SimulatedHal hal;
  std::array<std::uint32_t, SimulatedHal::kKeyWords> key{};
  key[0] = 0xDEADBEEFU;
  CHECK(is_ok(hal.load_key(0U, key)));
  CHECK(hal.load_key(SimulatedHal::kKeySlots, key) == Status::kOutOfRange);
  CHECK(is_ok(hal.request_key_vault_zeroize()));
  CHECK(hal.key_vault_zeroize_requested());
  // No read accessor exists by design: a test cannot read key material back.
}

void test_hal_shared_io_bounds() {
  SimulatedHal hal;
  std::uint32_t value = 0U;
  CHECK(is_ok(hal.write_shared_io(0U, 0x1234U)));
  CHECK(is_ok(hal.read_shared_io(0U, value)));
  CHECK(value == 0x1234U);
  CHECK(hal.write_shared_io(SimulatedHal::kSharedIoWords, 0U) == Status::kOutOfRange);
  CHECK(hal.read_shared_io(SimulatedHal::kSharedIoWords, value) == Status::kOutOfRange);
}

void test_accelerator_sequence_and_completion() {
  SimulatedHal hal;
  SimulatedAccelerator accelerator(hal);
  CHECK(accelerator.next_sequence() == 1U);
  CHECK(is_ok(accelerator.submit(make_descriptor(1U, Opcode::kNttMlKem))));
  CHECK(accelerator.next_sequence() == 2U);
  CHECK(accelerator.pending() == 1U);
  CHECK(accelerator.completed() == 0U);
  CHECK(is_ok(accelerator.step()));
  CHECK(accelerator.pending() == 0U);
  CHECK(accelerator.completed() == 1U);
  Completion completion{};
  CHECK(accelerator.pop_completion(completion));
  CHECK(completion.sequence == 1U);
  CHECK(completion.status == 0);
  CHECK(completion.output_len == 8U);
  CHECK(!accelerator.pop_completion(completion));
}

void test_accelerator_rejects_bad_descriptors() {
  SimulatedHal hal;
  SimulatedAccelerator accelerator(hal);
  CHECK(accelerator.submit(make_descriptor(2U, Opcode::kNttMlKem)) ==
        Status::kInvalidState);
  CHECK(accelerator.next_sequence() == 1U);

  Descriptor reserved = make_descriptor(1U, Opcode::kNttMlKem);
  reserved.reserved = 1U;
  CHECK(accelerator.submit(reserved) == Status::kInvalidArgument);

  Descriptor unknown = make_descriptor(1U, Opcode::kNttMlKem);
  unknown.opcode = 99U;
  CHECK(accelerator.submit(unknown) == Status::kUnsupported);

  Descriptor unaligned = make_descriptor(1U, Opcode::kNttMlKem);
  unaligned.input_addr = 2U;
  CHECK(accelerator.submit(unaligned) == Status::kInvalidArgument);

  Descriptor oversize = make_descriptor(1U, Opcode::kNttMlKem);
  oversize.input_len = SimulatedAccelerator::kSharedIoBytes + 4U;
  CHECK(accelerator.submit(oversize) == Status::kLengthMismatch);

  Descriptor out_of_window = make_descriptor(1U, Opcode::kNttMlKem);
  out_of_window.output_addr = SimulatedAccelerator::kSharedIoBytes;
  out_of_window.output_len = 4U;
  CHECK(accelerator.submit(out_of_window) == Status::kOutOfRange);

  CHECK(accelerator.next_sequence() == 1U);
  CHECK(accelerator.pending() == 0U);
}

void test_accelerator_queue_is_bounded() {
  SimulatedHal hal;
  SimulatedAccelerator accelerator(hal);
  for (std::uint32_t sequence = 1U; sequence <= 8U; ++sequence) {
    CHECK(is_ok(accelerator.submit(make_descriptor(sequence, Opcode::kSha3_256))));
  }
  CHECK(accelerator.pending() == SimulatedAccelerator::kQueueDepth);
  CHECK(accelerator.submit(make_descriptor(9U, Opcode::kSha3_256)) ==
        Status::kOutOfRange);
  CHECK(accelerator.next_sequence() == 9U);

  for (std::uint32_t step = 0U; step < 8U; ++step) {
    CHECK(is_ok(accelerator.step()));
  }
  CHECK(accelerator.completed() == SimulatedAccelerator::kQueueDepth);
  CHECK(is_ok(accelerator.submit(make_descriptor(9U, Opcode::kSha3_256))));
  CHECK(accelerator.step() == Status::kInvalidState);
  CHECK(accelerator.pending() == 1U);
  Completion completion{};
  CHECK(accelerator.pop_completion(completion));
  CHECK(is_ok(accelerator.step()));
  CHECK(accelerator.pending() == 0U);
}

void test_accelerator_fault_blocks_submission() {
  SimulatedHal hal;
  SimulatedAccelerator accelerator(hal);
  hal.latch_fault(0x4U);
  CHECK(accelerator.submit(make_descriptor(1U, Opcode::kNttMlKem)) ==
        Status::kInvalidState);
  CHECK(accelerator.next_sequence() == 1U);
}

}  // namespace

int main() {
  test_descriptor_layout();
  test_ring_fifo_and_bounds();
  test_hal_register_bounds();
  test_hal_fault_latch_and_zeroize_request();
  test_hal_key_vault_is_write_only();
  test_hal_shared_io_bounds();
  test_accelerator_sequence_and_completion();
  test_accelerator_rejects_bad_descriptors();
  test_accelerator_queue_is_bounded();
  test_accelerator_fault_blocks_submission();
  if (g_failures != 0) {
    std::cerr << g_failures << " check(s) failed\n";
    return 1;
  }
  std::cout << "pqfirmware host tests: passed\n";
  return 0;
}
