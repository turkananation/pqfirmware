#include "pqfw/protocol/frame_codec.hpp"

#include "pqfw/core/crc32c.hpp"

namespace pqfw {
namespace protocol {

namespace {

constexpr usize kMagicOffset = 0U;
constexpr usize kVersionOffset = 2U;
constexpr usize kKindOffset = 3U;
constexpr usize kSequenceOffset = 4U;
constexpr usize kPayloadLengthOffset = 8U;
constexpr usize kReservedOffset = 10U;
constexpr usize kPayloadOffset = kFrameHeaderBytes;

}  // namespace

Result<usize> FrameCodec::encode(const FrameView& frame, ByteSpan out) noexcept {
  if (!is_known_kind(static_cast<u8>(frame.kind))) {
    return Error::kInvalidArgument;
  }
  if (frame.payload.size() > kMaxPayloadBytes) {
    return Error::kOutOfRange;
  }
  const usize crc_offset = kPayloadOffset + frame.payload.size();
  const usize total = crc_offset + kFrameCrcBytes;
  if (out.size() < total) {
    return Error::kInvalidLength;
  }

  const Result<void> magic = write_be16(out, kMagicOffset, kFrameMagic);
  if (magic.is_err()) {
    return magic.error();
  }
  out[kVersionOffset] = kFrameVersion;
  out[kKindOffset] = static_cast<u8>(frame.kind);
  const Result<void> sequence = write_be32(out, kSequenceOffset, frame.sequence);
  if (sequence.is_err()) {
    return sequence.error();
  }
  const Result<void> length = write_be16(
      out, kPayloadLengthOffset, static_cast<u16>(frame.payload.size()));
  if (length.is_err()) {
    return length.error();
  }
  const Result<void> reserved = write_be16(out, kReservedOffset, 0U);
  if (reserved.is_err()) {
    return reserved.error();
  }
  for (usize index = 0U; index < frame.payload.size(); ++index) {
    out[kPayloadOffset + index] = frame.payload[index];
  }
  const u32 checksum = crc32c(ConstByteSpan(out.data(), crc_offset));
  const Result<void> crc = write_be32(out, crc_offset, checksum);
  if (crc.is_err()) {
    return crc.error();
  }
  return total;
}

Result<FrameView> FrameCodec::decode(ConstByteSpan bytes) noexcept {
  if (bytes.size() < kFrameHeaderBytes + kFrameCrcBytes) {
    return Error::kInvalidLength;
  }
  const Result<u16> magic = read_be16(bytes, kMagicOffset);
  if (magic.is_err()) {
    return magic.error();
  }
  if (magic.value() != kFrameMagic) {
    return Error::kInvalidArgument;
  }
  if (bytes[kVersionOffset] != kFrameVersion) {
    return Error::kUnsupported;
  }
  const u8 kind = bytes[kKindOffset];
  if (!is_known_kind(kind)) {
    return Error::kInvalidArgument;
  }
  const Result<u32> sequence = read_be32(bytes, kSequenceOffset);
  if (sequence.is_err()) {
    return sequence.error();
  }
  const Result<u16> payload_length = read_be16(bytes, kPayloadLengthOffset);
  if (payload_length.is_err()) {
    return payload_length.error();
  }
  const usize length = static_cast<usize>(payload_length.value());
  if (length > kMaxPayloadBytes) {
    return Error::kOutOfRange;
  }
  const Result<u16> reserved = read_be16(bytes, kReservedOffset);
  if (reserved.is_err()) {
    return reserved.error();
  }
  if (reserved.value() != 0U) {
    return Error::kInvalidArgument;
  }
  const usize crc_offset = kPayloadOffset + length;
  const usize expected = crc_offset + kFrameCrcBytes;
  if (bytes.size() != expected) {
    return Error::kInvalidLength;
  }
  const Result<u32> provided = read_be32(bytes, crc_offset);
  if (provided.is_err()) {
    return provided.error();
  }
  const u32 computed = crc32c(ConstByteSpan(bytes.data(), crc_offset));
  if (provided.value() != computed) {
    return Error::kCrcMismatch;
  }
  const Result<ConstByteSpan> payload =
      bytes.subspan(kPayloadOffset, length);
  if (payload.is_err()) {
    return payload.error();
  }
  return FrameView{static_cast<FrameKind>(kind), sequence.value(),
                   payload.value()};
}

}  // namespace protocol
}  // namespace pqfw
