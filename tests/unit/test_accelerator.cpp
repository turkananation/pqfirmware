// Accelerator HAL: descriptor codec and validation, H2D/D2H rings with
// doorbells, interrupt delivery, the CSR-stub binding (typed no-datapath) and
// the PQCore software Keccak accelerator binding (differential when linked).

#include <array>

#include "pqfw/abi/pqforge_hal_regs.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/accelerator.hpp"
#include "sim_host/sim_mmio.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Error;
using pqfw::Result;
using pqfw::i32;
using pqfw::u16;
using pqfw::u32;
using pqfw::u64;
using pqfw::u8;
using pqfw::usize;
using pqfw::hal::AccelOpcode;
using pqfw::hal::AcceleratorStatus;
using pqfw::hal::Completion;
using pqfw::hal::CompletionRing;
using pqfw::hal::CsrStubAccelerator;
using pqfw::hal::CsrStubKernel;
using pqfw::hal::Descriptor;
using pqfw::hal::DescriptorRing;
using pqfw::hal::IDoorbell;
using pqfw::hal::IIrqSink;
using pqfw::hal::IKernelAccelerator;
using pqfw::hal::IrqDelivery;
using pqfw::hal::MmioDoorbell;
using pqfw::hal::PqcoreSoftwareKernel;
using pqfw::hal::SoftwareAccelerator;
namespace regs = pqfw::abi::hal_regs;

constexpr u32 kSharedIoBytes = 0x8000U;

Descriptor make_descriptor(u32 sequence, u16 opcode = 16U) {
  Descriptor descriptor{};
  descriptor.sequence = sequence;
  descriptor.opcode = opcode;
  descriptor.flags = 0U;
  descriptor.input_len = 16U;
  descriptor.output_len = 16U;
  descriptor.input_addr = 0U;
  descriptor.output_addr = 32U;
  descriptor.key_handle = 0U;
  descriptor.reserved = 0U;
  return descriptor;
}

class RecordingSink final : public IIrqSink {
 public:
  void on_interrupt(u32 bits) noexcept override {
    last = bits;
    ++calls;
  }
  u32 last = 0U;
  u32 calls = 0U;
};

// The MMIO model enforces ring ownership: the host owns the H2D head and the
// D2H tail, the device owns the H2D tail and the D2H head. This adapter is the
// device side of that contract.
class DeviceDoorbell final : public IDoorbell {
 public:
  enum class Kind { kH2dTail, kD2hHead };

  DeviceDoorbell(pqfw::bsp::SimMmio& mmio, u32 offset, Kind kind) noexcept
      : mmio_(mmio), offset_(offset), kind_(kind) {}

  [[nodiscard]] Result<u32> read() const noexcept override {
    return mmio_.read32(offset_);
  }
  [[nodiscard]] Result<void> write(u32 value) noexcept override {
    return kind_ == Kind::kH2dTail ? mmio_.device_write_h2d_tail(value)
                                  : mmio_.device_write_d2h_head(value);
  }

 private:
  pqfw::bsp::SimMmio& mmio_;
  u32 offset_;
  Kind kind_;
};

u64 rotate_left64(u64 value, unsigned amount) {
  if (amount == 0U) {
    return value;
  }
  return (value << amount) | (value >> (64U - amount));
}

// Independent Keccak-f[1600] reference for the differential check. This is a
// test oracle, not a firmware implementation.
void keccak_f1600_reference(u64 state[25]) {
  static const u64 round_constants[24] = {
      0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
      0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
      0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
      0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
      0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
      0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
      0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
      0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
  static const unsigned rotations[24] = {1U,  3U,  6U,  10U, 15U, 21U, 28U, 36U,
                                        45U, 55U, 2U,  14U, 27U, 41U, 56U, 8U,
                                        25U, 43U, 62U, 18U, 39U, 61U, 20U, 44U};
  static const unsigned lanes[24] = {10U, 7U,  11U, 17U, 18U, 3U,  5U,  16U,
                                     8U,  21U, 24U, 4U,  15U, 23U, 19U, 13U,
                                     12U, 2U,  20U, 14U, 22U, 9U,  6U,  1U};
  for (unsigned round = 0U; round < 24U; ++round) {
    u64 column[5];
    for (unsigned x = 0U; x < 5U; ++x) {
      column[x] = state[x] ^ state[x + 5U] ^ state[x + 10U] ^ state[x + 15U] ^
                  state[x + 20U];
    }
    for (unsigned x = 0U; x < 5U; ++x) {
      const u64 mix = column[(x + 4U) % 5U] ^ rotate_left64(column[(x + 1U) % 5U], 1U);
      for (unsigned y = 0U; y < 25U; y += 5U) {
        state[y + x] ^= mix;
      }
    }
    u64 carry = state[1];
    for (unsigned index = 0U; index < 24U; ++index) {
      const unsigned lane = lanes[index];
      const u64 saved = state[lane];
      state[lane] = rotate_left64(carry, rotations[index]);
      carry = saved;
    }
    for (unsigned y = 0U; y < 25U; y += 5U) {
      u64 row[5];
      for (unsigned x = 0U; x < 5U; ++x) {
        row[x] = state[y + x];
      }
      for (unsigned x = 0U; x < 5U; ++x) {
        state[y + x] = row[x] ^ ((~row[(x + 1U) % 5U]) & row[(x + 2U) % 5U]);
      }
    }
    state[0] ^= round_constants[round];
  }
}

void test_descriptor_codec() {
  const Descriptor descriptor = make_descriptor(7U);
  std::array<u32, pqfw::hal::kDescriptorWords> words{};
  pqfw::hal::encode_descriptor(descriptor, words);
  PQFW_CHECK(words[0] == 7U);
  PQFW_CHECK((words[1] & 0xFFFFU) == 16U);
  const Result<Descriptor> decoded = pqfw::hal::decode_descriptor(words);
  PQFW_CHECK(decoded.is_ok());
  if (decoded.is_ok()) {
    PQFW_CHECK(decoded.value().sequence == descriptor.sequence);
    PQFW_CHECK(decoded.value().opcode == descriptor.opcode);
    PQFW_CHECK(decoded.value().input_len == descriptor.input_len);
    PQFW_CHECK(decoded.value().output_addr == descriptor.output_addr);
  }

  // Unknown opcode is a typed error, never a guess.
  words[1] = 0xFFFFU;
  PQFW_CHECK(pqfw::hal::decode_descriptor(words).error() == Error::kUnsupported);

  Completion completion{};
  completion.sequence = 3U;
  completion.status = 0;
  completion.output_len = 8U;
  std::array<u32, pqfw::hal::kCompletionWords> completion_words{};
  pqfw::hal::encode_completion(completion, completion_words);
  const Result<Completion> decoded_completion =
      pqfw::hal::decode_completion(completion_words);
  PQFW_CHECK(decoded_completion.is_ok());
  if (decoded_completion.is_ok()) {
    PQFW_CHECK(decoded_completion.value().sequence == 3U);
    PQFW_CHECK(decoded_completion.value().output_len == 8U);
  }
}

void test_descriptor_validation() {
  PQFW_CHECK(pqfw::hal::validate_descriptor(make_descriptor(1U), kSharedIoBytes).is_ok());

  Descriptor bad = make_descriptor(1U);
  bad.opcode = 0xFFFFU;
  PQFW_CHECK(pqfw::hal::validate_descriptor(bad, kSharedIoBytes).error() ==
             Error::kUnsupported);

  bad = make_descriptor(1U);
  bad.flags = 0x8000U;
  PQFW_CHECK(pqfw::hal::validate_descriptor(bad, kSharedIoBytes).error() ==
             Error::kInvalidArgument);

  bad = make_descriptor(1U);
  bad.reserved = 1U;
  PQFW_CHECK(pqfw::hal::validate_descriptor(bad, kSharedIoBytes).error() ==
             Error::kInvalidArgument);

  bad = make_descriptor(1U);
  bad.input_len = kSharedIoBytes + 4U;
  PQFW_CHECK(pqfw::hal::validate_descriptor(bad, kSharedIoBytes).error() ==
             Error::kOutOfRange);

  bad = make_descriptor(1U);
  bad.input_addr = 2U;
  PQFW_CHECK(pqfw::hal::validate_descriptor(bad, kSharedIoBytes).error() ==
             Error::kInvalidArgument);

  bad = make_descriptor(1U);
  bad.input_addr = kSharedIoBytes - 8U;
  bad.input_len = 16U;
  PQFW_CHECK(pqfw::hal::validate_descriptor(bad, kSharedIoBytes).error() ==
             Error::kOutOfRange);

  // Device-supplied lengths are never trusted: a completion may not claim
  // more output than the window holds, nor a nonzero length on failure.
  Completion completion{};
  completion.sequence = 1U;
  completion.status = 0;
  completion.output_len = kSharedIoBytes + 4U;
  PQFW_CHECK(pqfw::hal::validate_completion(completion, kSharedIoBytes).error() ==
             Error::kOutOfRange);
  completion.status = 5;
  completion.output_len = 4U;
  PQFW_CHECK(pqfw::hal::validate_completion(completion, kSharedIoBytes).error() ==
             Error::kInvalidArgument);
  completion.output_len = 0U;
  PQFW_CHECK(pqfw::hal::validate_completion(completion, kSharedIoBytes).is_ok());
}

void test_rings_and_doorbells() {
  pqfw::bsp::SimMmio mmio;
  MmioDoorbell h2d_head(mmio, regs::kH2dHeadDoorbell);
  DeviceDoorbell h2d_tail(mmio, regs::kH2dTailDoorbell, DeviceDoorbell::Kind::kH2dTail);
  DescriptorRing h2d(mmio, regs::kH2dRingAbsoluteOffset, h2d_head, h2d_tail,
                     static_cast<u32>(regs::kH2dRingEntries));
  PQFW_CHECK(h2d.capacity() == regs::kH2dRingEntries - 1U);

  PQFW_CHECK(h2d.push(make_descriptor(1U)).is_ok());
  const Result<u32> head = h2d_head.read();
  PQFW_CHECK(head.is_ok() && head.value() == 1U);
  const Result<Descriptor> popped = h2d.pop();
  PQFW_CHECK(popped.is_ok() && popped.value().sequence == 1U);
  const Result<u32> tail = h2d_tail.read();
  PQFW_CHECK(tail.is_ok() && tail.value() == 1U);
  PQFW_CHECK(h2d.pop().error() == Error::kNotFound);

  // Sequence numbers must be contiguous.
  PQFW_CHECK(h2d.push(make_descriptor(5U)).error() == Error::kInvalidArgument);
  PQFW_CHECK(h2d.push(make_descriptor(2U)).is_ok());

  // Ring full at capacity, then drain.
  for (u32 sequence = 3U; sequence <= h2d.capacity() + 1U; ++sequence) {
    PQFW_CHECK(h2d.push(make_descriptor(sequence)).is_ok());
  }
  PQFW_CHECK(h2d.push(make_descriptor(h2d.capacity() + 2U)).error() == Error::kBusy);
  for (u32 sequence = 2U; sequence <= h2d.capacity() + 1U; ++sequence) {
    const Result<Descriptor> entry = h2d.pop();
    PQFW_CHECK(entry.is_ok() && entry.value().sequence == sequence);
  }

  // A corrupted slot is rejected without being consumed, then discarded.
  PQFW_CHECK(h2d.push(make_descriptor(h2d.capacity() + 2U)).is_ok());
  PQFW_CHECK(mmio.write32(regs::kH2dRingAbsoluteOffset + 8U, 0xDEADBEEFU).is_ok());
  PQFW_CHECK(h2d.pop().error() == Error::kIntegrityFailed);
  PQFW_CHECK(h2d.corrupt_slots() == 1U);
  PQFW_CHECK(h2d.discard_head().is_ok());
  PQFW_CHECK(h2d.pop().error() == Error::kNotFound);

  // Completion ring: device produces, host consumes.
  DeviceDoorbell d2h_head(mmio, regs::kMailboxWindowOffset + regs::kD2hHeadDoorbell, DeviceDoorbell::Kind::kD2hHead);
  MmioDoorbell d2h_tail(mmio, regs::kMailboxWindowOffset + regs::kD2hTailDoorbell);
  CompletionRing d2h(mmio, regs::kD2hRingAbsoluteOffset, d2h_head, d2h_tail,
                     static_cast<u32>(regs::kD2hRingEntries));
  Completion completion{};
  completion.sequence = 1U;
  completion.status = 0;
  completion.output_len = 4U;
  PQFW_CHECK(d2h.push(completion).is_ok());
  const Result<u32> d2h_head_value = d2h_head.read();
  PQFW_CHECK(d2h_head_value.is_ok() && d2h_head_value.value() == 1U);
  const Result<Completion> received = d2h.pop();
  PQFW_CHECK(received.is_ok() && received.value().sequence == 1U);
  const Result<u32> d2h_tail_value = d2h_tail.read();
  PQFW_CHECK(d2h_tail_value.is_ok() && d2h_tail_value.value() == 1U);
}

void test_irq_delivery() {
  pqfw::bsp::SimMmio mmio;
  IrqDelivery delivery(mmio, regs::kCsrIrq, regs::kCsrIrqEnable);
  RecordingSink sink;

  PQFW_CHECK(mmio.write32(regs::kCsrIrqEnable, 0x3U).is_ok());
  mmio.raise_irq(0x5U);
  const Result<u32> delivered = delivery.service(sink);
  PQFW_CHECK(delivered.is_ok() && delivered.value() == 0x1U);
  PQFW_CHECK(sink.calls == 1U && sink.last == 0x1U);
  // Only the delivered bit was acknowledged.
  const Result<u32> pending = mmio.read32(regs::kCsrIrq);
  PQFW_CHECK(pending.is_ok() && pending.value() == 0x4U);

  // Nothing enabled: no callback, nothing acknowledged.
  const Result<u32> none = delivery.service(sink);
  PQFW_CHECK(none.is_ok() && none.value() == 0U);
  PQFW_CHECK(sink.calls == 1U);
}

void test_software_kernel() {
  PqcoreSoftwareKernel kernel;
  std::array<u64, 25> state{};
  for (usize index = 0U; index < state.size(); ++index) {
    state[index] = static_cast<u64>(index) * 0x0102030405060708ULL;
  }
  const std::array<u64, 25> input = state;
  const Result<void> permuted = kernel.keccak_permute(state.data(), 1U);

  if (PqcoreSoftwareKernel::linked()) {
    PQFW_CHECK(kernel.available());
    PQFW_CHECK(permuted.is_ok());
    std::array<u64, 25> expected = input;
    keccak_f1600_reference(expected.data());
    PQFW_CHECK(state == expected);
    // Unsupported shape: three states are not a PQCore operation.
    std::array<u64, 75> three{};
    PQFW_CHECK(kernel.keccak_permute(three.data(), 3U).error() == Error::kUnsupported);
    // Null pointer is refused by the bridge, not dereferenced.
    PQFW_CHECK(kernel.keccak_permute(nullptr, 1U).error() == Error::kUnsupported);
  } else {
    PQFW_CHECK(!kernel.available());
    PQFW_CHECK(permuted.error() == Error::kUnsupported);
    PQFW_CHECK(state == input);  // nothing was modified
  }

  // Descriptor engine: the permutation kernel does not implement a sponge, so
  // every opcode is a typed unsupported result with an error completion.
  SoftwareAccelerator accelerator(kernel);
  Completion completion{};
  PQFW_CHECK(accelerator.submit(make_descriptor(1U), completion).error() ==
             Error::kUnsupported);
  PQFW_CHECK(completion.sequence == 1U);
  PQFW_CHECK(completion.status == static_cast<i32>(Error::kUnsupported));
  PQFW_CHECK(completion.output_len == 0U);
  PQFW_CHECK(accelerator.status() == AcceleratorStatus::kReady);
  PQFW_CHECK(accelerator.capabilities().family_mask ==
             (PqcoreSoftwareKernel::linked() ? 1U : 0U));

  Descriptor bad = make_descriptor(2U);
  bad.input_len = kSharedIoBytes + 4U;
  Completion failed{};
  PQFW_CHECK(accelerator.submit(bad, failed).error() == Error::kOutOfRange);
  PQFW_CHECK(failed.status == static_cast<i32>(Error::kOutOfRange));
  PQFW_CHECK(failed.output_len == 0U);
}

void test_csr_stub() {
  pqfw::bsp::SimMmio mmio;
  MmioDoorbell h2d_head(mmio, regs::kH2dHeadDoorbell);
  DeviceDoorbell h2d_tail(mmio, regs::kH2dTailDoorbell, DeviceDoorbell::Kind::kH2dTail);
  DeviceDoorbell d2h_head(mmio, regs::kMailboxWindowOffset + regs::kD2hHeadDoorbell, DeviceDoorbell::Kind::kD2hHead);
  MmioDoorbell d2h_tail(mmio, regs::kMailboxWindowOffset + regs::kD2hTailDoorbell);
  DescriptorRing h2d(mmio, regs::kH2dRingAbsoluteOffset, h2d_head, h2d_tail,
                     static_cast<u32>(regs::kH2dRingEntries));
  CompletionRing d2h(mmio, regs::kD2hRingAbsoluteOffset, d2h_head, d2h_tail,
                     static_cast<u32>(regs::kD2hRingEntries));
  CsrStubAccelerator accelerator(h2d, d2h, mmio, regs::kCsrStatus);

  // The CSR stub is online once the accelerator asserts READY, but it
  // advertises no algorithm family: registers only.
  PQFW_CHECK(accelerator.status() == AcceleratorStatus::kBusy);
  PQFW_CHECK(mmio.write32(regs::kCsrStatus, regs::kStatusReady).is_ok());
  PQFW_CHECK(accelerator.status() == AcceleratorStatus::kReady);
  PQFW_CHECK(mmio.write32(regs::kCsrStatus, regs::kStatusFault).is_ok());
  PQFW_CHECK(accelerator.status() == AcceleratorStatus::kFaulted);
  PQFW_CHECK(mmio.write32(regs::kCsrStatus, regs::kStatusReady).is_ok());
  PQFW_CHECK(accelerator.capabilities().family_mask == 0U);

  Completion completion{};
  const Result<void> result = accelerator.submit(make_descriptor(1U), completion);
  PQFW_CHECK(result.error() == Error::kUnsupported);
  PQFW_CHECK(completion.sequence == 1U);
  PQFW_CHECK(completion.status == static_cast<i32>(Error::kUnsupported));
  PQFW_CHECK(completion.output_len == 0U);
  PQFW_CHECK(accelerator.doorbell_writes() == 1U);

  // The failure completion is on the D2H ring; the H2D ring was consumed.
  const Result<Completion> posted = d2h.pop();
  PQFW_CHECK(posted.is_ok() &&
             posted.value().status == static_cast<i32>(Error::kUnsupported));
  const Result<Descriptor> consumed = h2d.pop();
  PQFW_CHECK(consumed.is_ok());

  // Zeroize goes to the real CSR magic strobe.
  PQFW_CHECK(accelerator.zeroize().is_ok());
  PQFW_CHECK(mmio.zeroize_requested());

  // A malformed descriptor is refused before it reaches the ring.
  Descriptor bad = make_descriptor(2U);
  bad.reserved = 1U;
  Completion refused{};
  PQFW_CHECK(accelerator.submit(bad, refused).error() == Error::kInvalidArgument);
  PQFW_CHECK(refused.status == static_cast<i32>(Error::kInvalidArgument));
  PQFW_CHECK(h2d.used() == 0U);

  // The stub kernel never claims a datapath.
  CsrStubKernel kernel;
  PQFW_CHECK(!kernel.available());
  std::array<u64, 25> state{};
  PQFW_CHECK(kernel.keccak_permute(state.data(), 1U).error() == Error::kUnsupported);
}

void test_shared_io_copies() {
  pqfw::bsp::SimMmio mmio;
  std::array<u8, 12> source{};
  for (usize index = 0U; index < source.size(); ++index) {
    source[index] = static_cast<u8>(0x40U + index);
  }
  const u32 base = regs::kSharedIoWindowOffset;
  PQFW_CHECK(pqfw::hal::copy_to_shared(mmio, base, 0U,
                                      ConstByteSpan(source.data(), source.size()))
                 .is_ok());
  std::array<u8, 12> destination{};
  PQFW_CHECK(pqfw::hal::copy_from_shared(mmio, base, 0U,
                                         ByteSpan(destination.data(),
                                                  destination.size()))
                 .is_ok());
  PQFW_CHECK(source == destination);

  // Oversized or misaligned requests are refused, never truncated.
  std::array<u8, 0x8001> too_big{};
  PQFW_CHECK(pqfw::hal::copy_from_shared(mmio, base, 0U,
                                         ByteSpan(too_big.data(), too_big.size()))
                 .error() == Error::kOutOfRange);
  PQFW_CHECK(pqfw::hal::copy_from_shared(mmio, base, 2U,
                                         ByteSpan(destination.data(), 4U))
                 .error() == Error::kOutOfRange);
}

}  // namespace

void test_accelerator() {
  test_descriptor_codec();
  test_descriptor_validation();
  test_rings_and_doorbells();
  test_irq_delivery();
  test_software_kernel();
  test_csr_stub();
  test_shared_io_copies();
}
