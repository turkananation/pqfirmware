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
constexpr u32 kSharedIoBytes = 0x8000U;
constexpr u32 kNttCoefficients = 256U;
constexpr u32 kMlkemQ = 3329U;
constexpr u32 kMldsaQ = 8380417U;

u32 word_at(const std::array<u32, kDescriptorWords>& words, usize index) noexcept {
  return words[index];
}

// --- Keccak ---------------------------------------------------------------

u64 rotate_left(u64 value, u32 amount) noexcept {
  if (amount == 0U) {
    return value;
  }
  return (value << amount) | (value >> (64U - amount));
}

// Reference Keccak-f[1600] permutation (24 rounds).
void keccak_f1600(u64 state[25]) noexcept {
  constexpr u64 kRoundConstants[24] = {
      0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
      0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
      0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
      0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
      0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
      0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
      0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
      0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
  constexpr u32 kRotations[24] = {1U,  3U,  6U,  10U, 15U, 21U, 28U, 36U,
                                  45U, 55U, 2U,  14U, 27U, 41U, 56U, 8U,
                                  25U, 43U, 62U, 18U, 39U, 61U, 20U, 44U};
  constexpr u32 kPiLanes[24] = {10U, 7U,  11U, 17U, 18U, 3U,  5U,  16U,
                                8U,  21U, 24U, 4U,  15U, 23U, 19U, 13U,
                                12U, 2U,  20U, 14U, 22U, 9U,  6U,  1U};
  for (u32 round = 0U; round < 24U; ++round) {
    u64 column[5];
    for (u32 x = 0U; x < 5U; ++x) {
      column[x] = state[x] ^ state[x + 5U] ^ state[x + 10U] ^ state[x + 15U] ^
                  state[x + 20U];
    }
    for (u32 x = 0U; x < 5U; ++x) {
      const u64 mix =
          column[(x + 4U) % 5U] ^ rotate_left(column[(x + 1U) % 5U], 1U);
      for (u32 y = 0U; y < 25U; y += 5U) {
        state[y + x] ^= mix;
      }
    }
    u64 carry = state[1];
    for (u32 index = 0U; index < 24U; ++index) {
      const u32 lane = kPiLanes[index];
      const u64 saved = state[lane];
      state[lane] = rotate_left(carry, kRotations[index]);
      carry = saved;
    }
    for (u32 y = 0U; y < 25U; y += 5U) {
      u64 row[5];
      for (u32 x = 0U; x < 5U; ++x) {
        row[x] = state[y + x];
      }
      for (u32 x = 0U; x < 5U; ++x) {
        state[y + x] = row[x] ^ ((~row[(x + 1U) % 5U]) & row[(x + 2U) % 5U]);
      }
    }
    state[0] ^= kRoundConstants[round];
  }
}

// Incremental sponge over a kernel permutation: absorb first, then squeeze.
struct SpongeState {
  std::array<u64, 25> lanes;
  KeccakSpongeParams params;
  usize position;
  bool squeezing;
};

Result<void> sponge_absorb(IKernelAccelerator& kernel, SpongeState& sponge,
                           const u8* data, usize length) noexcept {
  if (sponge.squeezing) {
    return Error::kInvalidState;
  }
  for (usize index = 0U; index < length; ++index) {
    sponge.lanes[sponge.position / 8U] ^=
        static_cast<u64>(data[index]) << (8U * (sponge.position % 8U));
    ++sponge.position;
    if (sponge.position == sponge.params.rate_bytes) {
      const Result<void> permuted = kernel.keccak_permute(sponge.lanes.data(), 1U);
      if (permuted.is_err()) {
        return permuted;
      }
      sponge.position = 0U;
    }
  }
  return {};
}

Result<void> sponge_squeeze(IKernelAccelerator& kernel, SpongeState& sponge,
                            u8* out, usize length) noexcept {
  if (!sponge.squeezing) {
    sponge.lanes[sponge.position / 8U] ^=
        static_cast<u64>(sponge.params.domain)
        << (8U * (sponge.position % 8U));
    sponge.lanes[(sponge.params.rate_bytes - 1U) / 8U] ^=
        0x80ULL << (8U * ((sponge.params.rate_bytes - 1U) % 8U));
    const Result<void> permuted = kernel.keccak_permute(sponge.lanes.data(), 1U);
    if (permuted.is_err()) {
      return permuted;
    }
    sponge.position = 0U;
    sponge.squeezing = true;
  }
  for (usize index = 0U; index < length; ++index) {
    out[index] = static_cast<u8>(
        (sponge.lanes[sponge.position / 8U] >> (8U * (sponge.position % 8U))) &
        0xFFU);
    ++sponge.position;
    if (sponge.position == sponge.params.rate_bytes) {
      const Result<void> permuted = kernel.keccak_permute(sponge.lanes.data(), 1U);
      if (permuted.is_err()) {
        return permuted;
      }
      sponge.position = 0U;
    }
  }
  return {};
}

// --- NTT ------------------------------------------------------------------

u32 add_mod(u32 a, u32 b, u32 q) noexcept {
  const u32 sum = a + b;
  return (sum >= q) ? sum - q : sum;
}

u32 sub_mod(u32 a, u32 b, u32 q) noexcept { return (a >= b) ? a - b : a + q - b; }

u32 mul_mod(u32 a, u32 b, u32 q) noexcept {
  return static_cast<u32>((static_cast<u64>(a) * b) % q);
}

u32 pow_mod(u32 base, u32 exponent, u32 q) noexcept {
  u64 result = 1U;
  u64 factor = base % q;
  u32 remaining = exponent;
  while (remaining != 0U) {
    if ((remaining & 1U) != 0U) {
      result = (result * factor) % q;
    }
    factor = (factor * factor) % q;
    remaining >>= 1U;
  }
  return static_cast<u32>(result);
}

// Fermat inverse; q is prime and value is non-zero.
u32 inverse_mod(u32 value, u32 q) noexcept { return pow_mod(value, q - 2U, q); }

u32 bit_reverse(u32 value, u32 bits) noexcept {
  u32 reversed = 0U;
  for (u32 index = 0U; index < bits; ++index) {
    reversed = (reversed << 1U) | (value & 1U);
    value >>= 1U;
  }
  return reversed;
}

// Smallest primitive n-th root of unity modulo prime q, or 0 if n does not
// divide q-1.
u32 primitive_nth_root(u32 n, u32 q) noexcept {
  if (n == 0U || (q - 1U) % n != 0U) {
    return 0U;
  }
  for (u32 candidate = 2U; candidate < q; ++candidate) {
    const u32 root = pow_mod(candidate, (q - 1U) / n, q);
    if (pow_mod(root, n / 2U, q) == q - 1U) {
      return root;
    }
  }
  return 0U;
}

// Quadratic-CRT NTT: n | q-1 and zeta is a primitive n-th root. The output
// pairs (a[2p], a[2p+1]) are the residue modulo x^2 - zeta^(2*bitrev(p)+1), so
// pointwise multiplication of pairs is polynomial multiplication. The inverse
// restores the coefficient representation exactly.
Result<void> quadratic_crt_transform(u32* a, u32 n, u32 q,
                                     bool inverse) noexcept {
  if (a == nullptr || n < 4U || (n & (n - 1U)) != 0U) {
    return Error::kInvalidArgument;
  }
  const u32 zeta = primitive_nth_root(n, q);
  if (zeta == 0U) {
    return Error::kUnsupported;  // no primitive root: no transform
  }
  u32 width = 0U;
  for (u32 value = n; value > 1U; value >>= 1U) {
    ++width;
  }
  --width;  // bit width of the block counter (n/2 - 1 values)

  if (!inverse) {
    u32 k = 1U;
    for (u32 len = n / 2U; len >= 2U; len >>= 1U) {
      for (u32 start = 0U; start < n; start += 2U * len) {
        const u32 twiddle = pow_mod(zeta, bit_reverse(k, width), q);
        ++k;
        for (u32 j = start; j < start + len; ++j) {
          const u32 t = mul_mod(twiddle, a[j + len], q);
          a[j + len] = sub_mod(a[j], t, q);
          a[j] = add_mod(a[j], t, q);
        }
      }
    }
    return {};
  }

  const u32 zeta_inverse = inverse_mod(zeta, q);
  for (u32 len = 2U; len <= n / 2U; len <<= 1U) {
    // Same per-block twiddle as the forward layer; the butterfly is inverted.
    const u32 blocks = n / (2U * len);
    u32 k = blocks;
    for (u32 start = 0U; start < n; start += 2U * len) {
      const u32 twiddle = pow_mod(zeta_inverse, bit_reverse(k, width), q);
      ++k;
      for (u32 j = start; j < start + len; ++j) {
        const u32 u = a[j];
        const u32 v = a[j + len];
        a[j] = add_mod(u, v, q);
        a[j + len] = mul_mod(sub_mod(u, v, q), twiddle, q);
      }
    }
  }
  const u32 scale = inverse_mod(n / 2U, q);
  for (u32 index = 0U; index < n; ++index) {
    a[index] = mul_mod(a[index], scale, q);
  }
  return {};
}

}  // namespace

// --- Kernel: software datapath ---------------------------------------------

Result<void> IKernelAccelerator::keccak_sponge(const KeccakSpongeParams& params,
                                               const u8* in, usize in_len,
                                               u8* out, usize out_len) noexcept {
  if (params.rate_bytes == 0U || params.rate_bytes > 200U ||
      (params.rate_bytes % 8U) != 0U) {
    return Error::kInvalidArgument;
  }
  if ((in == nullptr && in_len != 0U) || (out == nullptr && out_len != 0U)) {
    return Error::kInvalidArgument;
  }
  SpongeState sponge{{}, params, 0U, false};
  const Result<void> absorbed = sponge_absorb(*this, sponge, in, in_len);
  if (absorbed.is_err()) {
    return absorbed;
  }
  return sponge_squeeze(*this, sponge, out, out_len);
}

Result<void> SoftwareKernel::keccak_permute(u64* states,
                                            u32 state_count) noexcept {
  if (states == nullptr || state_count == 0U) {
    return Error::kInvalidArgument;
  }
  for (u32 state = 0U; state < state_count; ++state) {
    keccak_f1600(states + static_cast<usize>(state) * 25U);
  }
  return {};
}

Result<void> SoftwareKernel::ntt_mlkem(u16* values, u32 count,
                                       bool inverse) noexcept {
  if (values == nullptr) {
    return Error::kInvalidArgument;
  }
  if (count != kNttCoefficients) {
    return Error::kInvalidLength;
  }
  std::array<u32, kNttCoefficients> work{};
  for (u32 index = 0U; index < count; ++index) {
    if (values[index] >= kMlkemQ) {
      return Error::kOutOfRange;
    }
    work[index] = values[index];
  }
  const Result<void> transformed =
      quadratic_crt_transform(work.data(), count, kMlkemQ, inverse);
  if (transformed.is_err()) {
    return transformed;
  }
  for (u32 index = 0U; index < count; ++index) {
    values[index] = static_cast<u16>(work[index]);
  }
  return {};
}

Result<void> SoftwareKernel::ntt_mldsa(i32* values, u32 count,
                                       bool inverse) noexcept {
  if (values == nullptr) {
    return Error::kInvalidArgument;
  }
  if (count != kNttCoefficients) {
    return Error::kInvalidLength;
  }
  std::array<u32, kNttCoefficients> work{};
  for (u32 index = 0U; index < count; ++index) {
    i64 value = static_cast<i64>(values[index]) % static_cast<i64>(kMldsaQ);
    if (value < 0) {
      value += static_cast<i64>(kMldsaQ);
    }
    work[index] = static_cast<u32>(value);
  }
  const Result<void> transformed =
      quadratic_crt_transform(work.data(), count, kMldsaQ, inverse);
  if (transformed.is_err()) {
    return transformed;
  }
  for (u32 index = 0U; index < count; ++index) {
    const u32 value = work[index];
    values[index] = (value > kMldsaQ / 2U)
                        ? static_cast<i32>(value) - static_cast<i32>(kMldsaQ)
                        : static_cast<i32>(value);
  }
  return {};
}

// --- Accelerators -----------------------------------------------------------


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
  // Bit 0: hash/sponge opcodes, bit 1: NTT opcodes.
  caps.family_mask = kernel_.available() ? 0x0003U : 0U;
  caps.max_input_bytes = 0x8000U;
  caps.max_output_bytes = 0x8000U;
  caps.ring_depth = 64U;
  return caps;
}

namespace {

void fail_completion(Completion& completion, u32 sequence, Error error) noexcept {
  completion.sequence = sequence;
  completion.status = static_cast<i32>(error);
  completion.output_len = 0U;
  completion.reserved = 0U;
}

}  // namespace

Result<void> SoftwareAccelerator::run_sponge(const Descriptor& descriptor,
                                             const KeccakSpongeParams& params,
                                             u32 output_bytes,
                                             Completion& completion) noexcept {
  if (mmio_ == nullptr) {
    fail_completion(completion, descriptor.sequence, Error::kUnsupported);
    return Error::kUnsupported;
  }
  if (descriptor.output_len < output_bytes ||
      ((output_bytes + 3U) & ~3U) > kSharedIoBytes - descriptor.output_addr) {
    fail_completion(completion, descriptor.sequence, Error::kInvalidLength);
    return Error::kInvalidLength;
  }
  SpongeState sponge{{}, params, 0U, false};
  u32 consumed = 0U;
  while (consumed < descriptor.input_len) {
    const u32 chunk = min_value(descriptor.input_len - consumed, 200U);
    std::array<u8, 200> block{};
    const Result<void> copied = copy_from_shared(
        *mmio_, shared_base_, descriptor.input_addr + consumed,
        ByteSpan(block.data(), chunk));
    if (copied.is_err()) {
      fail_completion(completion, descriptor.sequence, copied.error());
      return copied;
    }
    const Result<void> absorbed =
        sponge_absorb(kernel_, sponge, block.data(), chunk);
    if (absorbed.is_err()) {
      fail_completion(completion, descriptor.sequence, absorbed.error());
      return absorbed;
    }
    consumed += chunk;
  }
  u32 produced = 0U;
  while (produced < output_bytes) {
    const u32 chunk = min_value(output_bytes - produced, 200U);
    std::array<u8, 200> block{};
    const Result<void> squeezed =
        sponge_squeeze(kernel_, sponge, block.data(), chunk);
    if (squeezed.is_err()) {
      fail_completion(completion, descriptor.sequence, squeezed.error());
      return squeezed;
    }
    const Result<void> copied = copy_to_shared(
        *mmio_, shared_base_, descriptor.output_addr + produced,
        ConstByteSpan(block.data(), chunk));
    if (copied.is_err()) {
      fail_completion(completion, descriptor.sequence, copied.error());
      return copied;
    }
    produced += chunk;
  }
  completion.sequence = descriptor.sequence;
  completion.status = 0;
  completion.output_len = output_bytes;
  completion.reserved = 0U;
  return {};
}

Result<void> SoftwareAccelerator::run_ntt(const Descriptor& descriptor,
                                          bool mldsa, bool inverse,
                                          Completion& completion) noexcept {
  if (mmio_ == nullptr) {
    fail_completion(completion, descriptor.sequence, Error::kUnsupported);
    return Error::kUnsupported;
  }
  const u32 coefficient_bytes = mldsa ? 4U : 2U;
  const u32 expected = kNttCoefficients * coefficient_bytes;
  if (descriptor.input_len != expected || descriptor.output_len != expected ||
      expected > kSharedIoBytes - descriptor.input_addr ||
      expected > kSharedIoBytes - descriptor.output_addr) {
    fail_completion(completion, descriptor.sequence, Error::kInvalidLength);
    return Error::kInvalidLength;
  }
  std::array<u8, kNttCoefficients * 4U> raw{};
  const Result<void> copied = copy_from_shared(
      *mmio_, shared_base_, descriptor.input_addr,
      ByteSpan(raw.data(), expected));
  if (copied.is_err()) {
    fail_completion(completion, descriptor.sequence, copied.error());
    return copied;
  }
  Result<void> executed = Error::kUnsupported;
  if (mldsa) {
    std::array<i32, kNttCoefficients> values{};
    for (u32 index = 0U; index < kNttCoefficients; ++index) {
      const u32 offset = index * 4U;
      values[index] = static_cast<i32>(read_le32(raw.data() + offset));
    }
    executed = kernel_.ntt_mldsa(values.data(), kNttCoefficients, inverse);
    if (executed.is_ok()) {
      for (u32 index = 0U; index < kNttCoefficients; ++index) {
        const u32 offset = index * 4U;
        write_le32(raw.data() + offset, static_cast<u32>(values[index]));
      }
    }
  } else {
    std::array<u16, kNttCoefficients> values{};
    for (u32 index = 0U; index < kNttCoefficients; ++index) {
      const u32 offset = index * 2U;
      values[index] = read_le16(raw.data() + offset);
    }
    executed = kernel_.ntt_mlkem(values.data(), kNttCoefficients, inverse);
    if (executed.is_ok()) {
      for (u32 index = 0U; index < kNttCoefficients; ++index) {
        const u32 offset = index * 2U;
        write_le16(raw.data() + offset, values[index]);
      }
    }
  }
  if (executed.is_err()) {
    fail_completion(completion, descriptor.sequence, executed.error());
    return executed;
  }
  const Result<void> written = copy_to_shared(
      *mmio_, shared_base_, descriptor.output_addr,
      ConstByteSpan(raw.data(), expected));
  if (written.is_err()) {
    fail_completion(completion, descriptor.sequence, written.error());
    return written;
  }
  completion.sequence = descriptor.sequence;
  completion.status = 0;
  completion.output_len = expected;
  completion.reserved = 0U;
  return {};
}

Result<void> SoftwareAccelerator::submit(const Descriptor& descriptor,
                                         Completion& completion) noexcept {
  if (faulted_) {
    fail_completion(completion, descriptor.sequence, Error::kFaultLatched);
    return Error::kFaultLatched;
  }
  const Result<void> valid = validate_descriptor(descriptor, kSharedIoBytes);
  if (valid.is_err()) {
    fail_completion(completion, descriptor.sequence, valid.error());
    return valid;
  }
  switch (static_cast<AccelOpcode>(descriptor.opcode)) {
    case AccelOpcode::kSha3_256:
      return run_sponge(descriptor, KeccakSpongeParams{136U, 0x06U}, 32U,
                        completion);
    case AccelOpcode::kShake128:
      return run_sponge(descriptor, KeccakSpongeParams{168U, 0x1FU},
                        descriptor.output_len, completion);
    case AccelOpcode::kShake256:
      return run_sponge(descriptor, KeccakSpongeParams{136U, 0x1FU},
                        descriptor.output_len, completion);
    case AccelOpcode::kNttMlKem:
      return run_ntt(descriptor, false, false, completion);
    case AccelOpcode::kInttMlKem:
      return run_ntt(descriptor, false, true, completion);
    case AccelOpcode::kNttMlDsa:
      return run_ntt(descriptor, true, false, completion);
    case AccelOpcode::kInttMlDsa:
      return run_ntt(descriptor, true, true, completion);
  }
  fail_completion(completion, descriptor.sequence, Error::kUnsupported);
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
