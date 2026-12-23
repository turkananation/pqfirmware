// Framed UART transport tests: byte-stream framing, resynchronization and
// every rejection class, plus the command session (echo, version, quote)
// driven through the command router.
//
// The signer used here is a deterministic test hook, NOT cryptography: it
// proves the transport plumbing. The real ML-DSA quote is covered by
// test_attestation.cpp and the real LMS quote by the RV32 qemu run
// (scripts/run_uart_transport.py).

#include <array>

#include "pqfw/app/command_session.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/protocol/frame_codec.hpp"
#include "pqfw/protocol/frame_stream.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::u16;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::protocol::FrameCodec;
using pqfw::protocol::FrameKind;
using pqfw::protocol::FrameStreamDecoder;
using pqfw::protocol::FrameView;

struct Capture {
  std::array<u8, pqfw::kMaxFrameBytes> last{};
  usize last_length = 0U;
  u32 frames = 0U;
  bool fail = false;
};

pqfw::Result<void> capture_frame(void* context, ConstByteSpan frame) noexcept {
  auto* capture = static_cast<Capture*>(context);
  ++capture->frames;
  capture->last_length = frame.size();
  for (usize index = 0U; index < frame.size(); ++index) {
    capture->last[index] = frame[index];
  }
  return capture->fail ? pqfw::Result<void>{pqfw::Error::kInvalidState}
                       : pqfw::Result<void>{};
}

usize build_frame(FrameKind kind, u32 sequence, ConstByteSpan payload,
                  ByteSpan out) {
  const pqfw::Result<usize> encoded =
      FrameCodec::encode(FrameView{kind, sequence, payload}, out);
  return encoded.is_ok() ? encoded.value() : 0U;
}

// Requests use a monotonically increasing sequence so the session's replay
// window accepts them; replay-specific tests pick sequences explicitly.
u32 g_request_sequence = 1U;

usize request_frame_with_sequence(u16 command, u32 sequence, ConstByteSpan body,
                                  ByteSpan out) {
  std::array<u8, pqfw::kMaxPayloadBytes> payload{};
  pqfw::write_be16(payload.data(), command);
  for (usize index = 0U; index < body.size(); ++index) {
    payload[2U + index] = body[index];
  }
  return build_frame(FrameKind::kRequest, sequence,
                     ConstByteSpan(payload.data(), 2U + body.size()), out);
}

usize request_frame(u16 command, ConstByteSpan body, ByteSpan out) {
  return request_frame_with_sequence(command, g_request_sequence++, body, out);
}

void feed(FrameStreamDecoder& decoder, const u8* data, usize length) {
  for (usize index = 0U; index < length; ++index) {
    decoder.push(data[index]);
  }
}

pqfw::abi::PqcoreError fake_sha3(pqfw::abi::PqcoreModule /*module*/,
                                 const u8* input, u32 input_length,
                                 u8* digest_out,
                                 pqfw::abi::PqcoreServiceOutput* service) noexcept {
  for (usize index = 0U; index < pqfw::kHashBytes; ++index) {
    digest_out[index] = static_cast<u8>(0xA5U ^ index);
  }
  for (u32 index = 0U; index < input_length; ++index) {
    digest_out[index % pqfw::kHashBytes] ^= input[index];
  }
  if (service != nullptr) {
    service->indicator = 1U;
    service->written = static_cast<u32>(pqfw::kHashBytes);
  }
  return pqfw::abi::PqcoreError{pqfw::abi::kPqcoreOk, 0U};
}

pqfw::Result<u32> test_sign(void* context, ConstByteSpan message,
                           ByteSpan signature_out) noexcept {
  auto* calls = static_cast<u32*>(context);
  ++(*calls);
  if (signature_out.size() < 8U) {
    return pqfw::Error::kInvalidLength;
  }
  signature_out[0] = 0xAAU;
  signature_out[1] = static_cast<u8>(message.size());
  signature_out[2] = 0x55U;
  signature_out[3] = 0x5AU;
  for (usize index = 4U; index < 8U; ++index) {
    signature_out[index] = 0U;
  }
  return 8U;
}

pqfw::Result<u32> failing_sign(void* context, ConstByteSpan message,
                              ByteSpan signature_out) noexcept {
  static_cast<void>(context);
  static_cast<void>(message);
  static_cast<void>(signature_out);
  return pqfw::Error::kAuthenticationFailed;
}

struct WriterCapture {
  std::array<u8, 16U * pqfw::kMaxFrameBytes> bytes{};
  u32 length = 0U;
  u32 calls = 0U;
};

void capture_writer(void* context, const u8* data, u32 length) noexcept {
  auto* capture = static_cast<WriterCapture*>(context);
  ++capture->calls;
  for (u32 index = 0U; index < length && capture->length < capture->bytes.size();
       ++index) {
    capture->bytes[capture->length] = data[index];
    ++capture->length;
  }
}

// Pulls the response payload of the last written frame.
bool last_response(WriterCapture& capture, std::array<u8, pqfw::kMaxPayloadBytes>& payload,
                   usize& length) {
  if (capture.length == 0U) {
    return false;
  }
  // The capture may hold several frames; parse them all and keep the last.
  usize offset = 0U;
  bool found = false;
  while (offset + pqfw::kFrameHeaderBytes + pqfw::kFrameCrcBytes <=
         capture.length) {
    const u16 declared =
        static_cast<u16>((static_cast<u16>(capture.bytes[offset + 8U]) << 8U) |
                         capture.bytes[offset + 9U]);
    const usize frame_length =
        pqfw::kFrameHeaderBytes + static_cast<usize>(declared) + pqfw::kFrameCrcBytes;
    if (offset + frame_length > capture.length) {
      break;
    }
    const pqfw::Result<FrameView> view = FrameCodec::decode(
        ConstByteSpan(capture.bytes.data() + offset, frame_length));
    if (view.is_err()) {
      break;
    }
    length = view.value().payload.size();
    for (usize index = 0U; index < length; ++index) {
      payload[index] = view.value().payload[index];
    }
    found = true;
    offset += frame_length;
  }
  return found;
}

}  // namespace

void test_frame_stream_decoding() {
  std::array<u8, pqfw::kMaxFrameBytes> buffer{};
  const std::array<u8, 5> payload{1U, 2U, 3U, 4U, 5U};
  const usize length = build_frame(FrameKind::kRequest, 9U,
                                   ConstByteSpan(payload.data(), payload.size()),
                                   ByteSpan(buffer.data(), buffer.size()));
  PQFW_CHECK(length != 0U);

  // Byte-at-a-time delivery, exactly like a UART.
  Capture capture;
  FrameStreamDecoder decoder(&capture_frame, &capture);
  feed(decoder, buffer.data(), length);
  PQFW_CHECK(capture.frames == 1U);
  PQFW_CHECK(decoder.accepted() == 1U);
  PQFW_CHECK(decoder.rejected() == 0U);
  PQFW_CHECK(capture.last_length == length);
  PQFW_CHECK(capture.last[0] == buffer[0]);

  // Two frames back to back.
  feed(decoder, buffer.data(), length);
  PQFW_CHECK(capture.frames == 2U);
  PQFW_CHECK(decoder.accepted() == 2U);

  // Garbage prefix, then a valid frame: resynchronizes on the magic.
  const std::array<u8, 6> garbage{0x00U, 0x50U, 0x51U, 0xFFU, 0x50U, 0x12U};
  feed(decoder, garbage.data(), garbage.size());
  feed(decoder, buffer.data(), length);
  PQFW_CHECK(capture.frames == 3U);
  PQFW_CHECK(decoder.discarded_bytes() > 0U);

  // Bad CRC: rejected, no callback.
  std::array<u8, pqfw::kMaxFrameBytes> corrupt = buffer;
  corrupt[length - 1U] ^= 0xFFU;
  const u32 before = capture.frames;
  feed(decoder, corrupt.data(), length);
  PQFW_CHECK(capture.frames == before);
  PQFW_CHECK(decoder.rejected() == 1U);

  // Truncated frame: nothing until flush, then one rejection.
  feed(decoder, buffer.data(), length - 2U);
  PQFW_CHECK(capture.frames == before);
  decoder.flush();
  PQFW_CHECK(decoder.rejected() == 2U);
  // The decoder is usable afterwards.
  feed(decoder, buffer.data(), length);
  PQFW_CHECK(capture.frames == before + 1U);

  // Oversized declared payload is rejected at the header.
  std::array<u8, pqfw::kMaxFrameBytes> oversized = buffer;
  pqfw::write_be16(oversized.data() + 8U, 0xFFFFU);
  feed(decoder, oversized.data(), pqfw::kFrameHeaderBytes);
  PQFW_CHECK(decoder.rejected() == 3U);

  // Bad version, bad kind and non-zero reserved are each rejected.
  std::array<u8, pqfw::kMaxFrameBytes> bad_version = buffer;
  bad_version[2] = 2U;
  feed(decoder, bad_version.data(), pqfw::kFrameHeaderBytes);
  PQFW_CHECK(decoder.rejected() == 4U);
  std::array<u8, pqfw::kMaxFrameBytes> bad_kind = buffer;
  bad_kind[3] = 9U;
  feed(decoder, bad_kind.data(), pqfw::kFrameHeaderBytes);
  PQFW_CHECK(decoder.rejected() == 5U);
  std::array<u8, pqfw::kMaxFrameBytes> bad_reserved = buffer;
  bad_reserved[11] = 1U;
  feed(decoder, bad_reserved.data(), pqfw::kFrameHeaderBytes);
  PQFW_CHECK(decoder.rejected() == 6U);

  // Handler failure is counted separately from framing success.
  Capture failing;
  failing.fail = true;
  FrameStreamDecoder failing_decoder(&capture_frame, &failing);
  feed(failing_decoder, buffer.data(), length);
  PQFW_CHECK(failing_decoder.accepted() == 1U);
  PQFW_CHECK(failing_decoder.handler_failures() == 1U);

  // A null handler still validates and counts frames.
  FrameStreamDecoder no_handler;
  feed(no_handler, buffer.data(), length);
  PQFW_CHECK(no_handler.accepted() == 1U);
}

void test_command_session_dispatch() {
  WriterCapture writer;
  pqfw::app::CommandSession session;
  session.configure(&capture_writer, &writer);

  u32 sign_calls = 0U;
  const pqfw::app::QuoteSignerHooks hooks{
      pqfw::boot::SignatureAlgorithm::kLms, &test_sign, &sign_calls};
  pqfw::abi::PqcoreEngineApi engine{};
  engine.module_sha3_256 = &fake_sha3;
  const std::array<u8, 3> measured{1U, 2U, 3U};
  const pqfw::app::SessionConfig config{
      &engine, 0U, &hooks,
      ConstByteSpan(measured.data(), measured.size()), 5U};
  PQFW_CHECK(session.initialize(config).is_ok());
  PQFW_CHECK(session.initialize(config).error() == pqfw::Error::kInvalidState);

  std::array<u8, pqfw::kMaxFrameBytes> frame{};
  // Echo: the request body comes back verbatim.
  const std::array<u8, 4> echo_body{0xDEU, 0xADU, 0xBEU, 0xEFU};
  const usize echo_length = request_frame(
      pqfw::app::kCommandEcho, ConstByteSpan(echo_body.data(), echo_body.size()),
      ByteSpan(frame.data(), frame.size()));
  PQFW_CHECK(echo_length != 0U);
  feed(session.decoder(), frame.data(), echo_length);
  PQFW_CHECK(session.responses() == 1U);
  std::array<u8, pqfw::kMaxPayloadBytes> payload{};
  usize payload_length = 0U;
  PQFW_CHECK(last_response(writer, payload, payload_length));
  PQFW_CHECK(payload_length == echo_body.size());
  PQFW_CHECK(payload[0] == 0xDEU && payload[3] == 0xEFU);

  // Version: four bytes, patch level last.
  const usize version_length = request_frame(
      pqfw::app::kCommandVersion, ConstByteSpan(),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), version_length);
  PQFW_CHECK(session.responses() == 2U);
  PQFW_CHECK(last_response(writer, payload, payload_length));
  PQFW_CHECK(payload_length == 4U);
  PQFW_CHECK(payload[0] == static_cast<u8>(pqfw::kFirmwareVersionMajor));
  PQFW_CHECK(payload[1] == static_cast<u8>(pqfw::kFirmwareVersionMinor));

  // Unknown command: the router rejects it, no response is written.
  const std::array<u8, 1> none{};
  const usize unknown_length =
      request_frame(0x7777U, ConstByteSpan(none.data(), 0U),
                    ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), unknown_length);
  PQFW_CHECK(session.responses() == 2U);
  PQFW_CHECK(session.router().rejected() == 1U);

  // Corrupted CRC: the decoder rejects it before dispatch.
  std::array<u8, pqfw::kMaxFrameBytes> corrupt = frame;
  corrupt[unknown_length - 1U] ^= 0xFFU;
  feed(session.decoder(), corrupt.data(), unknown_length);
  PQFW_CHECK(session.responses() == 2U);

  // Quote request: the service signs with the injected hook.
  const std::array<u8, 32> nonce = [] {
    std::array<u8, 32> value{};
    for (usize index = 0U; index < value.size(); ++index) {
      value[index] = static_cast<u8>(index);
    }
    return value;
  }();
  const usize quote_length = request_frame(
      pqfw::app::kCommandAttestQuote, ConstByteSpan(nonce.data(), nonce.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), quote_length);
  PQFW_CHECK(session.responses() == 3U);
  PQFW_CHECK(sign_calls == 1U);
  PQFW_CHECK(last_response(writer, payload, payload_length));
  PQFW_CHECK(payload_length ==
             pqfw::boot::kQuoteBodyBytes + 8U);  // test signature is 8 bytes
  const pqfw::Result<pqfw::boot::QuoteBody> quote_body =
      pqfw::boot::decode_quote_body(
          ConstByteSpan(payload.data(), pqfw::boot::kQuoteBodyBytes));
  PQFW_CHECK(quote_body.is_ok());
  if (quote_body.is_ok()) {
    PQFW_CHECK(quote_body.value().nonce == nonce);
    PQFW_CHECK(quote_body.value().svn == 5U);
    PQFW_CHECK(quote_body.value().stage_count == 1U);
  }

  // A second quote in one boot is refused (stateful-signer reuse policy).
  // A fresh sequence keeps this a quote-policy rejection, not a replay one.
  const usize second_quote = request_frame(
      pqfw::app::kCommandAttestQuote, ConstByteSpan(nonce.data(), nonce.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), second_quote);
  PQFW_CHECK(session.responses() == 3U);
  PQFW_CHECK(sign_calls == 1U);
  PQFW_CHECK(session.replayed() == 0U);
}

void test_command_session_replay() {
  WriterCapture writer;
  pqfw::app::CommandSession session;
  session.configure(&capture_writer, &writer);
  pqfw::abi::PqcoreEngineApi engine{};
  engine.module_sha3_256 = &fake_sha3;
  const pqfw::app::SessionConfig config{
      &engine, 0U, nullptr, ConstByteSpan(), 0U};
  PQFW_CHECK(session.initialize(config).is_ok());

  std::array<u8, pqfw::kMaxFrameBytes> frame{};
  const std::array<u8, 2> body{0x11U, 0x22U};
  const usize length = request_frame_with_sequence(
      pqfw::app::kCommandEcho, 100U, ConstByteSpan(body.data(), body.size()),
      ByteSpan(frame.data(), frame.size()));
  PQFW_CHECK(length != 0U);
  feed(session.decoder(), frame.data(), length);
  PQFW_CHECK(session.responses() == 1U);

  // The exact same frame again is a replay: no response, no dispatch.
  feed(session.decoder(), frame.data(), length);
  PQFW_CHECK(session.responses() == 1U);
  PQFW_CHECK(session.replayed() == 1U);
  PQFW_CHECK(session.decoder().handler_failures() == 1U);

  // A sequence inside the window is accepted even with a gap (the
  // ReplayWindow policy tracks seen sequences, it does not require +1).
  const usize older = request_frame_with_sequence(
      pqfw::app::kCommandEcho, 99U, ConstByteSpan(body.data(), body.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), older);
  PQFW_CHECK(session.responses() == 2U);

  // Outside the 64-bit window: refused as too old.
  const usize too_old = request_frame_with_sequence(
      pqfw::app::kCommandEcho, 1U, ConstByteSpan(body.data(), body.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), too_old);
  PQFW_CHECK(session.responses() == 2U);
  PQFW_CHECK(session.replayed() == 2U);

  // Sequence zero is structurally invalid for the replay policy.
  const usize zero = request_frame_with_sequence(
      pqfw::app::kCommandEcho, 0U, ConstByteSpan(body.data(), body.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), zero);
  PQFW_CHECK(session.responses() == 2U);
  PQFW_CHECK(session.replayed() == 3U);

  // A new transport epoch restarts the sequence space.
  session.set_replay_epoch(1U);
  feed(session.decoder(), frame.data(), zero);
  PQFW_CHECK(session.responses() == 3U);
  PQFW_CHECK(session.replayed() == 3U);
}

void test_command_session_fail_closed() {
  // No signer hooks: the quote command fails closed, echo still works.
  WriterCapture writer;
  pqfw::app::CommandSession session;
  session.configure(&capture_writer, &writer);
  pqfw::abi::PqcoreEngineApi engine{};
  engine.module_sha3_256 = &fake_sha3;
  const std::array<u8, 2> measured{7U, 9U};
  const pqfw::app::SessionConfig config{
      &engine, 0U, nullptr, ConstByteSpan(measured.data(), measured.size()), 1U};
  PQFW_CHECK(session.initialize(config).is_ok());

  std::array<u8, pqfw::kMaxFrameBytes> frame{};
  const std::array<u8, 32> nonce{};
  const usize quote_length = request_frame(
      pqfw::app::kCommandAttestQuote, ConstByteSpan(nonce.data(), nonce.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(session.decoder(), frame.data(), quote_length);
  PQFW_CHECK(session.responses() == 0U);
  PQFW_CHECK(session.router().rejected() == 1U);

  // A failing signer also produces no response.
  WriterCapture failing_writer;
  pqfw::app::CommandSession failing;
  failing.configure(&capture_writer, &failing_writer);
  const pqfw::app::QuoteSignerHooks hooks{
      pqfw::boot::SignatureAlgorithm::kLms, &failing_sign, nullptr};
  const pqfw::app::SessionConfig failing_config{&engine, 0U, &hooks,
                                               ConstByteSpan(), 1U};
  PQFW_CHECK(failing.initialize(failing_config).is_ok());
  feed(failing.decoder(), frame.data(), quote_length);
  PQFW_CHECK(failing.responses() == 0U);

  // Malformed nonce length is rejected by the service policy.
  const std::array<u8, 8> short_nonce{};
  const usize short_length = request_frame(
      pqfw::app::kCommandAttestQuote,
      ConstByteSpan(short_nonce.data(), short_nonce.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(failing.decoder(), frame.data(), short_length);
  PQFW_CHECK(failing.responses() == 0U);

  // Null engine: initialize refuses.
  pqfw::app::CommandSession null_engine;
  null_engine.configure(&capture_writer, &writer);
  const pqfw::app::SessionConfig null_config{nullptr, 0U, nullptr,
                                             ConstByteSpan(), 1U};
  PQFW_CHECK(null_engine.initialize(null_config).error() ==
             pqfw::Error::kInvalidArgument);

  // Null writer: dispatch still works, nothing crashes.
  pqfw::app::CommandSession no_writer;
  no_writer.configure(nullptr, nullptr);
  PQFW_CHECK(no_writer.initialize(config).is_ok());
  const std::array<u8, 2> body{1U, 2U};
  const usize echo_length = request_frame(
      pqfw::app::kCommandEcho, ConstByteSpan(body.data(), body.size()),
      ByteSpan(frame.data(), frame.size()));
  feed(no_writer.decoder(), frame.data(), echo_length);
  PQFW_CHECK(no_writer.responses() == 1U);
}
