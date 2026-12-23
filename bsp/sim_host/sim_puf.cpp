#include "sim_host/sim_puf.hpp"

namespace pqfw {
namespace bsp {

PufSim::PufSim(u64 instance_seed) noexcept
    : instance_seed_(instance_seed), noise_seed_(instance_seed ^ 0x9E3779B9U),
      error_rate_(0U), config_{}, golden_{}, secret_{}, attempt_(0U),
      failed_boots_(0U), last_corrected_(0U), configured_(false),
      enrolled_(false), fallback_required_(false) {
  fill_golden();
}

u64 PufSim::next_random(u64& state) const noexcept {
  state += 0x9E3779B97F4A7C15ULL;
  u64 value = state;
  value = (value ^ (value >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  value = (value ^ (value >> 27U)) * 0x94D049BB133111EBULL;
  return value ^ (value >> 31U);
}

void PufSim::fill_golden() noexcept {
  u64 state = instance_seed_ ^ 0x5055465F53494D00ULL;
  for (u32 index = 0U; index < kResponseBytes; ++index) {
    golden_[index] = static_cast<u8>(next_random(state) & 0xFFU);
  }
}

u8 PufSim::golden_bit(u32 bit) const noexcept {
  const u32 byte = bit / 8U;
  const u32 shift = bit % 8U;
  return static_cast<u8>((static_cast<u32>(golden_[byte]) >> shift) & 1U);
}

Result<void> PufSim::configure(const hal::PufConfig& config) noexcept {
  if (config.attempts_per_boot == 0U || config.consecutive_fail_boots == 0U ||
      config.max_corrected_bits > kMaxCorrectableBits) {
    return Error::kInvalidArgument;
  }
  config_ = config;
  error_rate_ = config.noise_per_mille;
  configured_ = true;
  return {};
}

Result<u32> PufSim::enroll(ByteSpan helper_out) noexcept {
  if (!configured_) {
    return Error::kNotInitialized;
  }
  if (helper_out.size() < kHelperBytes) {
    return Error::kInvalidLength;
  }
  // Idempotent: the secret and helper are deterministic for this instance, so
  // a resumed enrollment rewrites the same helper data after a power loss.
  // The root secret comes from this instance's response, never from a caller
  // buffer; it is kept here only so the model can reproduce it.
  u64 secret_state = instance_seed_ ^ 0xA5A5F00DULL;
  for (u32 index = 0U; index < kSecretBytes; ++index) {
    secret_[index] = static_cast<u8>(next_random(secret_state) & 0xFFU);
  }
  u32 helper_index = 0U;
  for (u32 bit = 0U; bit < kSecretBytes * 8U; ++bit) {
    const u32 secret_bit =
        (static_cast<u32>(secret_[bit / 8U]) >> (bit % 8U)) & 1U;
    for (u32 repeat = 0U; repeat < kRepetition; ++repeat) {
      const u32 code_bit = secret_bit;
      const u32 position = bit * kRepetition + repeat;
      u8 byte = static_cast<u8>(code_bit ^ golden_bit(position));
      if ((helper_index % 8U) == 0U) {
        helper_out[helper_index / 8U] = 0U;
      }
      if (byte != 0U) {
        helper_out[helper_index / 8U] =
            static_cast<u8>(helper_out[helper_index / 8U] |
                            (1U << (helper_index % 8U)));
      }
      ++helper_index;
    }
  }
  enrolled_ = true;
  return kHelperBytes;
}

Result<void> PufSim::reproduce(ConstByteSpan helper,
                               ByteSpan secret_out) noexcept {
  if (!configured_) {
    return Error::kNotInitialized;
  }
  if (!enrolled_) {
    return Error::kNotInitialized;
  }
  if (helper.size() < kHelperBytes || secret_out.size() < kSecretBytes) {
    return Error::kInvalidLength;
  }
  const u32 attempts = config_.attempts_per_boot;
  for (; attempt_ < attempts; ++attempt_) {
    u64 noise_state = noise_seed_ ^ (static_cast<u64>(attempt_) *
                                    0x9E3779B97F4A7C15ULL);
    u32 corrected = 0U;
    for (u32 bit = 0U; bit < kSecretBytes * 8U; ++bit) {
      u32 ones = 0U;
      for (u32 repeat = 0U; repeat < kRepetition; ++repeat) {
        const u32 position = bit * kRepetition + repeat;
        u32 raw = golden_bit(position);
        // Model bit errors: flip when the noise draw is below the rate.
        const u32 draw = static_cast<u32>(next_random(noise_state) % 1000U);
        if (draw < error_rate_) {
          raw ^= 1U;
        }
        const u32 code =
            (static_cast<u32>(helper[position / 8U]) >> (position % 8U)) & 1U;
        ones += code ^ raw;
      }
      const u32 bit_value = (ones > (kRepetition / 2U)) ? 1U : 0U;
      corrected += (ones < kRepetition - ones) ? ones : kRepetition - ones;
      if (bit_value != 0U) {
        secret_out[bit / 8U] = static_cast<u8>(
            secret_out[bit / 8U] | (1U << (bit % 8U)));
      } else {
        secret_out[bit / 8U] = static_cast<u8>(
            secret_out[bit / 8U] & ~(1U << (bit % 8U)));
      }
    }
    last_corrected_ = corrected;
    if (corrected <= config_.max_corrected_bits) {
      failed_boots_ = 0U;
      ++attempt_;
      return {};
    }
  }
  ++failed_boots_;
  if (failed_boots_ >= config_.consecutive_fail_boots) {
    fallback_required_ = true;
  }
  return Error::kIntegrityFailed;
}

}  // namespace bsp
}  // namespace pqfw
