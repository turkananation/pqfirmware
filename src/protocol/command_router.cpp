#include "pqfw/protocol/command_router.hpp"

namespace pqfw {
namespace protocol {

Result<void> CommandRouter::register_handler(CommandId id,
                                             CommandHandler handler,
                                             void* context) noexcept {
  if (handler == nullptr) {
    return Error::kInvalidArgument;
  }
  if (count_ >= kMaxHandlers) {
    return Error::kOutOfRange;
  }
  for (usize index = 0U; index < count_; ++index) {
    if (entries_[index].registered && entries_[index].id == id) {
      return Error::kInvalidArgument;
    }
  }
  entries_[count_] = CommandEntry{id, handler, context, true};
  ++count_;
  return {};
}

Result<u32> CommandRouter::dispatch(CommandId id, ConstByteSpan payload,
                                    ByteSpan response) noexcept {
  for (usize index = 0U; index < count_; ++index) {
    const CommandEntry& entry = entries_[index];
    if (entry.registered && entry.id == id) {
      return entry.handler(entry.context, payload, response);
    }
  }
  return Error::kNotFound;
}

Result<usize> CommandRouter::process(ConstByteSpan request_frame,
                                     ByteSpan response_frame) noexcept {
  const Result<FrameView> decoded = FrameCodec::decode(request_frame);
  if (decoded.is_err()) {
    ++rejected_;
    return decoded.error();
  }
  const FrameView& request = decoded.value();
  if (request.kind != FrameKind::kRequest) {
    ++rejected_;
    return Error::kInvalidArgument;
  }
  if (request.payload.size() < 2U) {
    ++rejected_;
    return Error::kInvalidLength;
  }
  const CommandId id =
      static_cast<CommandId>(read_be16(request.payload.data()));
  const Result<ConstByteSpan> body = request.payload.subspan(2U, request.payload.size() - 2U);
  if (body.is_err()) {
    ++rejected_;
    return body.error();
  }

  // Reserve the response buffer for the handler; the frame encoder adds the
  // header and CRC afterwards.
  if (response_frame.size() < kFrameHeaderBytes + kFrameCrcBytes) {
    ++rejected_;
    return Error::kInvalidLength;
  }
  const usize max_payload = response_frame.size() - kFrameHeaderBytes - kFrameCrcBytes;
  const usize payload_capacity = min_value(max_payload, kMaxPayloadBytes);
  const Result<ByteSpan> payload_area =
      response_frame.subspan(kFrameHeaderBytes, payload_capacity);
  if (payload_area.is_err()) {
    ++rejected_;
    return payload_area.error();
  }

  const Result<u32> handled = dispatch(id, body.value(), payload_area.value());
  if (handled.is_err()) {
    ++rejected_;
    return handled.error();
  }
  if (static_cast<usize>(handled.value()) > payload_capacity) {
    ++rejected_;
    return Error::kInternal;
  }
  ++dispatched_;

  const FrameView response{FrameKind::kResponse, request.sequence,
                           ConstByteSpan(payload_area.value().data(),
                                         static_cast<usize>(handled.value()))};
  return FrameCodec::encode(response, response_frame);
}

}  // namespace protocol
}  // namespace pqfw
