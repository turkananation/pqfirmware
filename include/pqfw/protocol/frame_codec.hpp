#ifndef PQFW_PROTOCOL_FRAME_CODEC_HPP
#define PQFW_PROTOCOL_FRAME_CODEC_HPP

// Transport frame codec, wire-compatible with pqforge_hal transport v1.
//
// Big-endian layout:
//   offset  size  field
//   0       2     magic 0x5046
//   2       1     version (1)
//   3       1     kind
//   4       4     sequence
//   8       2     payload length
//   10      2     reserved (0)
//   12      N     payload
//   12+N    4     CRC-32C over header and payload
//
// Decoding rejects truncated and extended frames, unknown kinds, oversized
// payloads, non-zero reserved fields, and CRC mismatches. Every length is
// checked before it is used.

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {
namespace protocol {

enum class FrameKind : u8 {
  kRequest = 1,
  kResponse = 2,
  kInterrupt = 3,
  kError = 4,
};

inline constexpr u16 kFrameMagic = 0x5046U;
inline constexpr u8 kFrameVersion = 1U;
inline constexpr usize kFrameHeaderBytes = pqfw::kFrameHeaderBytes;
inline constexpr usize kFrameCrcBytes = pqfw::kFrameCrcBytes;
inline constexpr usize kMaxPayloadBytes = pqfw::kMaxPayloadBytes;
inline constexpr usize kMaxFrameBytes = pqfw::kMaxFrameBytes;

struct FrameView {
  FrameKind kind;
  u32 sequence;
  ConstByteSpan payload;
};

class FrameCodec {
 public:
  // Encodes into `out` and returns the number of bytes written.
  [[nodiscard]] static Result<usize> encode(const FrameView& frame,
                                           ByteSpan out) noexcept;

  // Validates `bytes` and returns a view into it. The view is only valid
  // while `bytes` is.
  [[nodiscard]] static Result<FrameView> decode(ConstByteSpan bytes) noexcept;

  [[nodiscard]] static bool is_known_kind(u8 raw) noexcept {
    return raw >= static_cast<u8>(FrameKind::kRequest) &&
           raw <= static_cast<u8>(FrameKind::kError);
  }
};

}  // namespace protocol
}  // namespace pqfw

#endif  // PQFW_PROTOCOL_FRAME_CODEC_HPP
