#include "pqfw/hal/accelerator.hpp"

#include "pqfw/core/crc32c.hpp"

namespace pqfw {
namespace hal {

#if defined(PQFW_HAVE_PQCORE_ACCEL)
// Bridge C ABI implemented by rust/pqcore_accel_bridge; it calls PQCore's
// SoftwareKeccakAccelerator. Returns 0 on success.
extern "C" u32 pqfw_pqcore_keccak_permute(u64* states, u32 state_count);
#endif

namespace {

constexpr u32 kWordBytes = 4U;
constexpr u32 kRingWordBytes = static_cast<u32>(kDescriptorWords * kWordBytes);

u32 word_at(const std::array<u32, kDescriptorWords>& words, usize index) noexcept {
  return words[index];
}

}  // namespace

bool is_known_opcode(u16 opcode) noexcept {
  switch (static_cast<AccelOpcode>(opcode)) {
    case AccelOpcode::kNttMlKem:
    case AccelOpcode::kInttMlKem:
    case AccelOpcode::kNttMlDsa:
    case AccelOpcode::kInttMlDsa:
    case AccelOpcode::kSha3_256:
    case AccelOpcode::kShake128:
    case AccelOpcode::kShake256:
      return true;
  }
  return false;
}

void encode_descriptor(const Descriptor& descriptor,
                       std::array<u32, kDescriptorWords>& words) noexcept {
  words[0] = descriptor.sequence;
  words[1] = static_cast<u32>(descriptor.opcode) | (static_cast<u32>(descriptor.flags) << 16U);
  words[2] = descriptor.input_len;
  words[3] = descriptor.output_len;
  words[4] = descriptor.input_addr;
  words[5] = descriptor.output_addr;
  words[6] = descriptor.key_handle;
  words[7] = descriptor.reserved;
}

Result<Descriptor> decode_descriptor(
    const std::array<u32, kDescriptorWords>& words) noexcept {
  Descriptor descriptor{};
  descriptor.sequence = word_at(words, 0U);
  descriptor.opcode = static_cast<u16>(word_at(words, 1U) & 0xFFFFU);
  descriptor.flags = static_cast<u16>(word_at(words, 1U) >> 16U);
  descriptor.input_len = word_at(words, 2U);
  descriptor.output_len = word_at(words, 3U);
  descriptor.input_addr = word_at(words, 4U);
  descriptor.output_addr = word_at(words, 5U);
  descriptor.key_handle = word_at(words, 6U);
  descriptor.reserved = word_at(words, 7U);
  if (!is_known_opcode(descriptor.opcode)) {
    return Error::kUnsupported;
  }
  return descriptor;
}

void encode_completion(const Completion& completion,
                       std::array<u32, kCompletionWords>& words) noexcept {
  words[0] = completion.sequence;
  words[1] = static_cast<u32>(completion.status);
  words[2] = completion.output_len;
  words[3] = completion.reserved;
}

Result<Completion> decode_completion(
    const std::array<u32, kCompletionWords>& words) noexcept {
  Completion completion{};
  completion.sequence = words[0];
  completion.status = static_cast<i32>(words[1]);
  completion.output_len = words[2];
  completion.reserved = words[3];
  return completion;
}

Result<void> validate_descriptor(const Descriptor& descriptor,
                                 u32 shared_io_bytes) noexcept {
  if (!is_known_opcode(descriptor.opcode)) {
    return Error::kUnsupported;
  }
  if ((descriptor.flags & ~kDescriptorFlagKnown) != 0U) {
    return Error::kInvalidArgument;
  }
  if (descriptor.reserved != 0U) {
    return Error::kInvalidArgument;
  }
  if (descriptor.input_len > shared_io_bytes ||
      descriptor.output_len > shared_io_bytes) {
    return Error::kOutOfRange;
  }
  if ((descriptor.input_addr % kWordBytes) != 0U ||
      (descriptor.output_addr % kWordBytes) != 0U) {
    return Error::kInvalidArgument;
  }
  if (descriptor.input_addr > shared_io_bytes - descriptor.input_len ||
      descriptor.output_addr > shared_io_bytes - descriptor.output_len) {
    return Error::kOutOfRange;
  }
  return {};
}

Result<void> validate_completion(const Completion& completion,
                                 u32 shared_io_bytes) noexcept {
  if (completion.reserved != 0U) {
    return Error::kInvalidArgument;
  }
  if (completion.status == 0) {
    if (completion.output_len > shared_io_bytes) {
      return Error::kOutOfRange;
    }
  } else if (completion.output_len != 0U) {
    return Error::kInvalidArgument;
  }
  return {};
}

// --- IRQ delivery -----------------------------------------------------------

Result<u32> IrqDelivery::service(IIrqSink& sink) noexcept {
  const Result<u32> pending = mmio_.read32(irq_offset_);
  if (pending.is_err()) {
    return pending.error();
  }
  const Result<u32> enabled = mmio_.read32(irq_enable_offset_);
  if (enabled.is_err()) {
    return enabled.error();
  }
  const u32 delivered = pending.value() & enabled.value();
  if (delivered == 0U) {
    return 0U;
  }
  sink.on_interrupt(delivered);
  const Result<void> acknowledged = mmio_.write32(irq_offset_, delivered);
  if (acknowledged.is_err()) {
    return acknowledged.error();
  }
  return delivered;
}

// --- Descriptor ring --------------------------------------------------------

DescriptorRing::DescriptorRing(IMmio& mmio, u32 ring_offset, IDoorbell& head,
                               IDoorbell& tail, u32 entries) noexcept
    : mmio_(mmio), ring_offset_(ring_offset), head_(head), tail_(tail),
      entries_((entries >= 2U && entries <= kMaxEntries) ? entries : 0U),
      last_pushed_(0U), last_popped_(0U), corrupt_(0U), crc_{} {}

u32 DescriptorRing::next(u32 index, u32 entries) noexcept {
  return (index + 1U == entries) ? 0U : index + 1U;
}

Result<u32> DescriptorRing::slot_offset(u32 index) const noexcept {
  if (entries_ == 0U || index >= entries_) {
    return Error::kInvalidState;
  }
  const u32 offset = ring_offset_ + index * kRingWordBytes;
  if (offset / kWordBytes >= mmio_.window_bytes() / kWordBytes) {
    return Error::kOutOfRange;
  }
  return offset;
}

u32 DescriptorRing::used() const noexcept {
  const Result<u32> head = head_.read();
  const Result<u32> tail = tail_.read();
  if (head.is_err() || tail.is_err()) {
    return 0U;
  }
  return (head.value() >= tail.value())
             ? head.value() - tail.value()
             : entries_ - (tail.value() - head.value());
}

Result<void> DescriptorRing::push(const Descriptor& descriptor) noexcept {
  const Result<u32> head = head_.read();
  if (head.is_err()) {
    return head.error();
  }
  const Result<u32> tail = tail_.read();
  if (tail.is_err()) {
    return tail.error();
  }
  if (next(head.value(), entries_) == tail.value()) {
    return Error::kBusy;
  }
  if (descriptor.sequence != last_pushed_ + 1U) {
    return Error::kInvalidArgument;
  }
  const Result<u32> offset = slot_offset(head.value());
  if (offset.is_err()) {
    return offset.error();
  }
  std::array<u32, kDescriptorWords> words{};
  encode_descriptor(descriptor, words);
  for (usize index = 0U; index < words.size(); ++index) {
    const Result<void> written =
        mmio_.write32(offset.value() + static_cast<u32>(index) * kWordBytes,
                      words[index]);
    if (written.is_err()) {
      return written.error();
    }
  }
  crc_[head.value()] = crc32c_words(words.data(), words.size());
  last_pushed_ = descriptor.sequence;
  return head_.write(next(head.value(), entries_));
}

Result<Descriptor> DescriptorRing::pop() noexcept {
  const Result<u32> head = head_.read();
  if (head.is_err()) {
    return head.error();
  }
  const Result<u32> tail = tail_.read();
  if (tail.is_err()) {
    return tail.error();
  }
  if (head.value() == tail.value()) {
    return Error::kNotFound;
  }
  const Result<u32> offset = slot_offset(tail.value());
  if (offset.is_err()) {
    return offset.error();
  }
  std::array<u32, kDescriptorWords> words{};
  for (usize index = 0U; index < words.size(); ++index) {
    const Result<u32> word =
        mmio_.read32(offset.value() + static_cast<u32>(index) * kWordBytes);
    if (word.is_err()) {
      return word.error();
    }
    words[index] = word.value();
  }
  if (crc32c_words(words.data(), words.size()) != crc_[tail.value()]) {
    ++corrupt_;
    return Error::kIntegrityFailed;
  }
  const Result<Descriptor> descriptor = decode_descriptor(words);
  if (descriptor.is_err()) {
    return descriptor.error();
  }
  if (descriptor.value().sequence != last_popped_ + 1U) {
    return Error::kIntegrityFailed;
  }
  last_popped_ = descriptor.value().sequence;
  const Result<void> published = tail_.write(next(tail.value(), entries_));
  if (published.is_err()) {
    return published.error();
  }
  return descriptor;
}

Result<void> DescriptorRing::discard_head() noexcept {
  const Result<u32> head = head_.read();
  const Result<u32> tail = tail_.read();
  if (head.is_err() || tail.is_err()) {
    return Error::kInvalidState;
  }
  if (head.value() == tail.value()) {
    return Error::kNotFound;
  }
  return tail_.write(next(tail.value(), entries_));
}

// --- Completion ring --------------------------------------------------------

CompletionRing::CompletionRing(IMmio& mmio, u32 ring_offset, IDoorbell& head,
                               IDoorbell& tail, u32 entries) noexcept
    : mmio_(mmio), ring_offset_(ring_offset), head_(head), tail_(tail),
      entries_((entries >= 2U && entries <= kMaxEntries) ? entries : 0U),
      last_pushed_(0U), last_popped_(0U), crc_{} {}

u32 CompletionRing::next(u32 index, u32 entries) noexcept {
  return (index + 1U == entries) ? 0U : index + 1U;
}

Result<u32> CompletionRing::slot_offset(u32 index) const noexcept {
  if (entries_ == 0U || index >= entries_) {
    return Error::kInvalidState;
  }
  const u32 offset =
      ring_offset_ + index * static_cast<u32>(kCompletionWords * kWordBytes);
  if (offset / kWordBytes >= mmio_.window_bytes() / kWordBytes) {
    return Error::kOutOfRange;
  }
  return offset;
}

u32 CompletionRing::used() const noexcept {
  const Result<u32> head = head_.read();
  const Result<u32> tail = tail_.read();
  if (head.is_err() || tail.is_err()) {
    return 0U;
  }
  return (head.value() >= tail.value())
             ? head.value() - tail.value()
             : entries_ - (tail.value() - head.value());
}

Result<void> CompletionRing::push(const Completion& completion) noexcept {
  const Result<u32> head = head_.read();
  const Result<u32> tail = tail_.read();
  if (head.is_err() || tail.is_err()) {
    return Error::kInvalidState;
  }
  if (next(head.value(), entries_) == tail.value()) {
    return Error::kBusy;
  }
  if (completion.sequence != last_pushed_ + 1U) {
    return Error::kInvalidArgument;
  }
  const Result<u32> offset = slot_offset(head.value());
  if (offset.is_err()) {
    return offset.error();
  }
  std::array<u32, kCompletionWords> words{};
  encode_completion(completion, words);
  for (usize index = 0U; index < words.size(); ++index) {
    const Result<void> written =
        mmio_.write32(offset.value() + static_cast<u32>(index) * kWordBytes,
                      words[index]);
    if (written.is_err()) {
      return written.error();
    }
  }
  crc_[head.value()] = crc32c_words(words.data(), words.size());
  last_pushed_ = completion.sequence;
  return head_.write(next(head.value(), entries_));
}

Result<Completion> CompletionRing::pop() noexcept {
  const Result<u32> head = head_.read();
  const Result<u32> tail = tail_.read();
  if (head.is_err() || tail.is_err()) {
    return Error::kInvalidState;
  }
  if (head.value() == tail.value()) {
    return Error::kNotFound;
  }
  const Result<u32> offset = slot_offset(tail.value());
  if (offset.is_err()) {
    return offset.error();
  }
  std::array<u32, kCompletionWords> words{};
  for (usize index = 0U; index < words.size(); ++index) {
    const Result<u32> word =
        mmio_.read32(offset.value() + static_cast<u32>(index) * kWordBytes);
    if (word.is_err()) {
      return word.error();
    }
    words[index] = word.value();
  }
  if (crc32c_words(words.data(), words.size()) != crc_[tail.value()]) {
    return Error::kIntegrityFailed;
  }
  const Result<Completion> completion = decode_completion(words);
  if (completion.is_err()) {
    return completion.error();
  }
  if (completion.value().sequence != last_popped_ + 1U) {
    return Error::kIntegrityFailed;
  }
  last_popped_ = completion.value().sequence;
  const Result<void> published = tail_.write(next(tail.value(), entries_));
  if (published.is_err()) {
    return published.error();
  }
  return completion;
}

Result<void> CompletionRing::discard_head() noexcept {
  const Result<u32> head = head_.read();
  const Result<u32> tail = tail_.read();
  if (head.is_err() || tail.is_err()) {
    return Error::kInvalidState;
  }
  if (head.value() == tail.value()) {
    return Error::kNotFound;
  }
  return tail_.write(next(tail.value(), entries_));
}

// --- Accelerators -----------------------------------------------------------

AcceleratorCapabilities SoftwareAccelerator::capabilities() const noexcept {
  AcceleratorCapabilities caps{};
  caps.abi_version = 1U;
  caps.family_mask = kernel_.available() ? 0x0001U : 0U;
  caps.max_input_bytes = 0x8000U;
  caps.max_output_bytes = 0x8000U;
  caps.ring_depth = 64U;
  return caps;
}

Result<void> SoftwareAccelerator::submit(const Descriptor& descriptor,
                                         Completion& completion) noexcept {
  if (faulted_) {
    return Error::kFaultLatched;
  }
  const Result<void> valid = validate_descriptor(descriptor, 0x8000U);
  if (valid.is_err()) {
    completion.sequence = descriptor.sequence;
    completion.status = static_cast<i32>(valid.error());
    completion.output_len = 0U;
    completion.reserved = 0U;
    return valid.error();
  }
  // The PQCore software accelerator boundary implemented here is the Keccak
  // permutation. Descriptor opcodes need a sponge (SHA3/SHAKE) or an NTT
  // datapath; neither is bound by a permutation-only kernel, so they are a
  // typed "no datapath" rather than an approximate answer.
  completion.sequence = descriptor.sequence;
  completion.status = static_cast<i32>(Error::kUnsupported);
  completion.output_len = 0U;
  completion.reserved = 0U;
  return Error::kUnsupported;
}

Result<void> PqcoreSoftwareKernel::keccak_permute(u64* states,
                                                  u32 state_count) noexcept {
#if defined(PQFW_HAVE_PQCORE_ACCEL)
  const u32 status = pqfw_pqcore_keccak_permute(states, state_count);
  return (status == 0U) ? Result<void>() : Result<void>(Error::kUnsupported);
#else
  static_cast<void>(states);
  static_cast<void>(state_count);
  return Error::kUnsupported;
#endif
}

CsrStubAccelerator::CsrStubAccelerator(DescriptorRing& h2d,
                                       CompletionRing& d2h, IMmio& mmio,
                                       u32 status_offset) noexcept
    : h2d_(h2d), d2h_(d2h), mmio_(mmio), status_offset_(status_offset),
      doorbell_writes_(0U) {}

AcceleratorCapabilities CsrStubAccelerator::capabilities() const noexcept {
  AcceleratorCapabilities caps{};
  caps.abi_version = 1U;
  caps.family_mask = 0U;  // registers only: no algorithm family datapath
  caps.max_input_bytes = 0x8000U;
  caps.max_output_bytes = 0x8000U;
  caps.ring_depth = 64U;
  return caps;
}

AcceleratorStatus CsrStubAccelerator::status() const noexcept {
  const Result<u32> status = mmio_.read32(status_offset_);
  if (status.is_err()) {
    return AcceleratorStatus::kOffline;
  }
  if ((status.value() & 0x8U) != 0U) {  // STATUS.FAULT
    return AcceleratorStatus::kFaulted;
  }
  return ((status.value() & 0x1U) != 0U) ? AcceleratorStatus::kReady
                                        : AcceleratorStatus::kBusy;
}

Result<void> CsrStubAccelerator::submit(const Descriptor& descriptor,
                                        Completion& completion) noexcept {
  const Result<void> valid = validate_descriptor(descriptor, 0x8000U);
  if (valid.is_err()) {
    completion.sequence = descriptor.sequence;
    completion.status = static_cast<i32>(valid.error());
    completion.output_len = 0U;
    completion.reserved = 0U;
    return valid.error();
  }
  const Result<void> queued = h2d_.push(descriptor);
  if (queued.is_err()) {
    return queued.error();
  }
  ++doorbell_writes_;
  // No datapath exists: the device side reports a typed failure completion.
  Completion failed{};
  failed.sequence = descriptor.sequence;
  failed.status = static_cast<i32>(Error::kUnsupported);
  failed.output_len = 0U;
  failed.reserved = 0U;
  const Result<void> posted = d2h_.push(failed);
  if (posted.is_err()) {
    return posted.error();
  }
  completion = failed;
  return Error::kUnsupported;
}

Result<void> CsrStubAccelerator::zeroize() noexcept {
  return mmio_.write32(0x28U, 0xDEAD55AAU);
}

// --- Shared I/O copies ------------------------------------------------------

Result<void> copy_from_shared(IMmio& mmio, u32 shared_base, u32 offset,
                              ByteSpan out) noexcept {
  constexpr u32 kSharedBytes = 0x8000U;
  if ((offset % kWordBytes) != 0U || out.size() > kSharedBytes ||
      offset > kSharedBytes - static_cast<u32>(out.size())) {
    return Error::kOutOfRange;
  }
  usize index = 0U;
  while (index < out.size()) {
    const Result<u32> read =
        mmio.read32(shared_base + offset + static_cast<u32>(index));
    if (read.is_err()) {
      return read.error();
    }
    const u32 word = read.value();
    for (u32 lane = 0U; lane < kWordBytes && index < out.size(); ++lane) {
      out[index] = static_cast<u8>((word >> (lane * 8U)) & 0xFFU);
      ++index;
    }
  }
  return {};
}

Result<void> copy_to_shared(IMmio& mmio, u32 shared_base, u32 offset,
                            ConstByteSpan in) noexcept {
  constexpr u32 kSharedBytes = 0x8000U;
  if ((offset % kWordBytes) != 0U || in.size() > kSharedBytes ||
      offset > kSharedBytes - static_cast<u32>(in.size())) {
    return Error::kOutOfRange;
  }
  usize index = 0U;
  u32 word_offset = offset;
  while (index < in.size()) {
    u32 word = 0U;
    for (u32 lane = 0U; lane < kWordBytes && index < in.size(); ++lane) {
      word |= static_cast<u32>(in[index]) << (lane * 8U);
      ++index;
    }
    const Result<void> written = mmio.write32(shared_base + word_offset, word);
    if (written.is_err()) {
      return written.error();
    }
    word_offset += kWordBytes;
  }
  return {};
}

}  // namespace hal
}  // namespace pqfw
