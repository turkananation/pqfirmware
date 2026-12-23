#include "pqfw/protocol/frame_stream.hpp"

namespace pqfw {
namespace protocol {

namespace {

constexpr u8 kMagicHigh = 0x50U;  // 'P'
constexpr u8 kMagicLow = 0x46U;   // 'F'
constexpr usize kPayloadLengthOffset = 8U;
constexpr usize kReservedOffset = 10U;
constexpr usize kVersionOffset = 2U;
constexpr usize kKindOffset = 3U;

}  // namespace

void FrameStreamDecoder::reset() noexcept {
  length_ = 0U;
  expected_ = 0U;
  state_ = State::kSyncHigh;
}

bool FrameStreamDecoder::header_length_valid() noexcept {
  const u16 payload_length = static_cast<u16>(
      (static_cast<u16>(buffer_[kPayloadLengthOffset]) << 8U) |
      static_cast<u16>(buffer_[kPayloadLengthOffset + 1U]));
  if (payload_length > kMaxPayloadBytes) {
    return false;
  }
  expected_ =
      kFrameHeaderBytes + static_cast<usize>(payload_length) + kFrameCrcBytes;
  return expected_ <= buffer_.size();
}

void FrameStreamDecoder::push(u8 byte) noexcept {
  switch (state_) {
    case State::kSyncHigh:
      if (byte == kMagicHigh) {
        buffer_[0] = byte;
        length_ = 1U;
        state_ = State::kSyncLow;
      } else {
        ++discarded_;
      }
      return;
    case State::kSyncLow:
      if (byte == kMagicLow) {
        buffer_[1] = byte;
        length_ = 2U;
        state_ = State::kHeader;
      } else if (byte == kMagicHigh) {
        buffer_[0] = byte;  // a new candidate starts here
        length_ = 1U;
      } else {
        ++discarded_;
        reset();
      }
      return;
    case State::kHeader:
      buffer_[length_] = byte;
      ++length_;
      if (length_ == kFrameHeaderBytes) {
        // Structural header checks before trusting the declared length:
        // version, kind, reserved field and the payload bound.
        const bool version_ok = buffer_[kVersionOffset] == kFrameVersion;
        const bool kind_ok = FrameCodec::is_known_kind(buffer_[kKindOffset]);
        const bool reserved_ok =
            buffer_[kReservedOffset] == 0U && buffer_[kReservedOffset + 1U] == 0U;
        if (!version_ok || !kind_ok || !reserved_ok || !header_length_valid()) {
          ++rejected_;
          reset();
          return;
        }
        state_ = State::kBody;
      }
      return;
    case State::kBody:
      buffer_[length_] = byte;
      ++length_;
      if (length_ == expected_) {
        const Result<FrameView> decoded =
            FrameCodec::decode(ConstByteSpan(buffer_.data(), length_));
        if (decoded.is_ok()) {
          ++accepted_;
          if (handler_ != nullptr) {
            if (handler_(context_, ConstByteSpan(buffer_.data(), length_))
                    .is_err()) {
              ++handler_failures_;
            }
          }
        } else {
          ++rejected_;
        }
        reset();
      }
      return;
    default:
      reset();
      return;
  }
}

void FrameStreamDecoder::flush() noexcept {
  if (state_ != State::kSyncHigh && state_ != State::kSyncLow) {
    ++rejected_;
  }
  reset();
}

}  // namespace protocol
}  // namespace pqfw
