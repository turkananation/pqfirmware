#include <array>

#include "pqfw/protocol/audit_log.hpp"
#include "pqfw/protocol/command_router.hpp"
#include "pqfw/protocol/frame_codec.hpp"
#include "pqfw/protocol/replay_window.hpp"
#include "pqfw/protocol/spsc_ring.hpp"
#include "test_support.hpp"

namespace {

using pqfw::ByteSpan;
using pqfw::ConstByteSpan;
using pqfw::Result;
using pqfw::u32;
using pqfw::u8;
using pqfw::usize;
using pqfw::protocol::CommandHandler;
using pqfw::protocol::CommandId;
using pqfw::protocol::CommandRouter;
using pqfw::protocol::FrameCodec;
using pqfw::protocol::FrameKind;
using pqfw::protocol::FrameView;
using pqfw::protocol::ReplayWindow;
using pqfw::protocol::SpscRing;

usize build_frame(FrameKind kind, u32 sequence, ConstByteSpan payload,
                  ByteSpan out) {
  const Result<usize> encoded =
      FrameCodec::encode(FrameView{kind, sequence, payload}, out);
  return encoded.is_ok() ? encoded.value() : 0U;
}

Result<u32> echo_handler(void* context, ConstByteSpan request,
                         ByteSpan response) noexcept {
  auto* calls = static_cast<u32*>(context);
  ++(*calls);
  const usize count = pqfw::min_value(request.size(), response.size());
  for (usize index = 0U; index < count; ++index) {
    response[index] = request[index];
  }
  return static_cast<u32>(count);
}

}  // namespace

void test_frame_roundtrip() {
  std::array<u8, pqfw::kMaxFrameBytes> buffer{};
  const std::array<u8, 3> payload{1U, 2U, 3U};
  const usize length = build_frame(FrameKind::kRequest, 42U,
                                   ConstByteSpan(payload.data(), payload.size()),
                                   ByteSpan(buffer.data(), buffer.size()));
  PQFW_CHECK(length == 12U + payload.size() + 4U);

  const Result<FrameView> decoded =
      FrameCodec::decode(ConstByteSpan(buffer.data(), length));
  PQFW_CHECK(decoded.is_ok());
  PQFW_CHECK(decoded.value().kind == FrameKind::kRequest);
  PQFW_CHECK(decoded.value().sequence == 42U);
  PQFW_CHECK(decoded.value().payload.size() == payload.size());
  for (usize index = 0U; index < payload.size(); ++index) {
    PQFW_CHECK(decoded.value().payload[index] == payload[index]);
  }

  // Empty payload.
  const usize empty_length = build_frame(FrameKind::kResponse, 7U,
                                         ConstByteSpan(), ByteSpan(buffer.data(), buffer.size()));
  PQFW_CHECK(empty_length == 16U);
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(buffer.data(), empty_length)).is_ok());

  // Maximum payload.
  std::array<u8, pqfw::kMaxPayloadBytes> big{};
  for (usize index = 0U; index < big.size(); ++index) {
    big[index] = static_cast<u8>(index & 0xFFU);
  }
  const usize big_length =
      build_frame(FrameKind::kInterrupt, 1U, ConstByteSpan(big.data(), big.size()),
                  ByteSpan(buffer.data(), buffer.size()));
  PQFW_CHECK(big_length == pqfw::kMaxFrameBytes);
  const Result<FrameView> big_decoded =
      FrameCodec::decode(ConstByteSpan(buffer.data(), big_length));
  PQFW_CHECK(big_decoded.is_ok());
  PQFW_CHECK(big_decoded.value().payload.size() == big.size());
  // One byte over the payload maximum is rejected at encode time.
  std::array<u8, pqfw::kMaxPayloadBytes + 1U> too_big{};
  PQFW_CHECK(FrameCodec::encode(
                 FrameView{FrameKind::kRequest, 1U,
                           ConstByteSpan(too_big.data(), too_big.size())},
                 ByteSpan(buffer.data(), buffer.size()))
                 .is_err());
}

void test_frame_rejections() {
  std::array<u8, pqfw::kMaxFrameBytes> buffer{};
  const std::array<u8, 3> payload{9U, 8U, 7U};
  const usize length = build_frame(FrameKind::kResponse, 5U,
                                   ConstByteSpan(payload.data(), payload.size()),
                                   ByteSpan(buffer.data(), buffer.size()));
  PQFW_CHECK(length != 0U);

  // Truncated.
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(buffer.data(), length - 1U)).is_err());
  // Too short to hold a header.
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(buffer.data(), 15U)).is_err());
  // Extended.
  buffer[length] = 0U;
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(buffer.data(), length + 1U)).is_err());
  buffer[length] = 0U;

  // Corrupted CRC.
  std::array<u8, pqfw::kMaxFrameBytes> corrupt = buffer;
  corrupt[length - 1U] ^= 0xFFU;
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(corrupt.data(), length)).error() ==
             pqfw::Error::kCrcMismatch);

  // Bad magic.
  std::array<u8, pqfw::kMaxFrameBytes> bad_magic = buffer;
  bad_magic[0] ^= 0xFFU;
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(bad_magic.data(), length)).is_err());

  // Bad version.
  std::array<u8, pqfw::kMaxFrameBytes> bad_version = buffer;
  bad_version[2] = 2U;
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(bad_version.data(), length)).error() ==
             pqfw::Error::kUnsupported);

  // Unknown kind.
  std::array<u8, pqfw::kMaxFrameBytes> bad_kind = buffer;
  bad_kind[3] = 9U;
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(bad_kind.data(), length)).is_err());

  // Non-zero reserved field.
  std::array<u8, pqfw::kMaxFrameBytes> bad_reserved = buffer;
  bad_reserved[11] = 1U;
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(bad_reserved.data(), length)).is_err());

  // Oversized declared payload.
  std::array<u8, pqfw::kMaxFrameBytes> oversized = buffer;
  pqfw::write_be16(oversized.data() + 8U,
                   static_cast<pqfw::u16>(pqfw::kMaxPayloadBytes + 1U));
  PQFW_CHECK(FrameCodec::decode(ConstByteSpan(oversized.data(), length)).error() ==
             pqfw::Error::kOutOfRange);

  // Output buffer too small on encode.
  std::array<u8, 8> tiny{};
  PQFW_CHECK(FrameCodec::encode(FrameView{FrameKind::kRequest, 1U,
                                         ConstByteSpan(payload.data(), payload.size())},
                               ByteSpan(tiny.data(), tiny.size()))
                 .is_err());
}

void test_replay_window_order() {
  ReplayWindow window;
  PQFW_CHECK(window.accept(0U) == ReplayWindow::Outcome::kInvalid);
  PQFW_CHECK(window.accept(1U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.accept(1U) == ReplayWindow::Outcome::kReplay);
  PQFW_CHECK(window.accept(2U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.accept(1U) == ReplayWindow::Outcome::kReplay);
  PQFW_CHECK(window.is_seen(1U));
  PQFW_CHECK(!window.is_seen(3U));

  // Out-of-order within the window.
  PQFW_CHECK(window.accept(10U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.accept(5U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.accept(5U) == ReplayWindow::Outcome::kReplay);
  PQFW_CHECK(window.accept(3U) == ReplayWindow::Outcome::kAccepted);

  // Slide beyond the window: everything older than highest-63 is too old.
  PQFW_CHECK(window.accept(200U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.accept(100U) == ReplayWindow::Outcome::kTooOld);
  PQFW_CHECK(window.accept(136U) == ReplayWindow::Outcome::kTooOld);
  PQFW_CHECK(window.accept(137U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.accept(138U) == ReplayWindow::Outcome::kAccepted);
  PQFW_CHECK(window.highest() == 200U);
}

void test_spsc_ring_fifo() {
  SpscRing<u32, 4U> ring;
  PQFW_CHECK(ring.capacity() == 3U);
  PQFW_CHECK(ring.empty());
  PQFW_CHECK(!ring.full());

  PQFW_CHECK(ring.push(1U));
  PQFW_CHECK(ring.push(2U));
  PQFW_CHECK(ring.push(3U));
  PQFW_CHECK(ring.full());
  PQFW_CHECK(ring.size() == 3U);
  PQFW_CHECK(!ring.push(4U));

  u32 value = 0U;
  PQFW_CHECK(ring.pop(value));
  PQFW_CHECK(value == 1U);
  PQFW_CHECK(!ring.full());
  PQFW_CHECK(ring.push(4U));

  PQFW_CHECK(ring.pop(value));
  PQFW_CHECK(value == 2U);
  PQFW_CHECK(ring.pop(value));
  PQFW_CHECK(value == 3U);
  PQFW_CHECK(ring.pop(value));
  PQFW_CHECK(value == 4U);
  PQFW_CHECK(!ring.pop(value));
  PQFW_CHECK(ring.empty());

  // Long wrap run.
  for (u32 cycle = 0U; cycle < 100U; ++cycle) {
    PQFW_CHECK(ring.push(cycle));
    PQFW_CHECK(ring.pop(value));
    PQFW_CHECK(value == cycle);
  }

  PQFW_CHECK(ring.push(7U));
  PQFW_CHECK(ring.push(8U));
  ring.clear();
  PQFW_CHECK(ring.empty());
}

void test_audit_log_chain() {
  pqfw::protocol::AuditLog log;
  PQFW_CHECK(log.size() == 0U);
  PQFW_CHECK(log.verify_chain().is_ok());
  for (u32 index = 0U; index < 5U; ++index) {
    PQFW_CHECK(log.append(0x100U + index, index, 1000U + index).is_ok());
  }
  PQFW_CHECK(log.size() == 5U);
  PQFW_CHECK(log.at(0U).event == 0x100U);
  PQFW_CHECK(log.at(4U).event == 0x104U);
  PQFW_CHECK(log.verify_chain().is_ok());
  const u32 head_before = log.head();

  // Overflow keeps the last kCapacity records and the chain still verifies.
  for (u32 index = 5U; index < pqfw::kAuditLogEntries + 3U; ++index) {
    PQFW_CHECK(log.append(index, index, index).is_ok());
  }
  PQFW_CHECK(log.size() == pqfw::kAuditLogEntries);
  PQFW_CHECK(log.verify_chain().is_ok());
  PQFW_CHECK(log.head() != head_before);

#if defined(PQFW_FAULT_INJECTION)
  pqfw::protocol::AuditLog corrupted;
  PQFW_CHECK(corrupted.append(1U, 2U, 3U).is_ok());
  corrupted.inject_record_corruption_for_test(0U, 0xDEADBEEFU);
  PQFW_CHECK(corrupted.verify_chain().is_err());
#endif
}

void test_command_router_dispatch() {
  std::array<u8, 64> request_buffer{};
  std::array<u8, 64> response_buffer{};
  const std::array<u8, 4> request_payload{0x12U, 0x34U, 0xAAU, 0xBBU};
  const usize request_length =
      build_frame(FrameKind::kRequest, 99U,
                  ConstByteSpan(request_payload.data(), request_payload.size()),
                  ByteSpan(request_buffer.data(), request_buffer.size()));
  PQFW_CHECK(request_length != 0U);

  u32 calls = 0U;
  CommandRouter router;
  PQFW_CHECK(router.register_handler(0x1234U, echo_handler, &calls).is_ok());
  PQFW_CHECK(router.register_handler(0x1234U, echo_handler, &calls).is_err());

  const Result<usize> dispatched = router.process(
      ConstByteSpan(request_buffer.data(), request_length),
      ByteSpan(response_buffer.data(), response_buffer.size()));
  PQFW_CHECK(dispatched.is_ok());
  PQFW_CHECK(calls == 1U);
  PQFW_CHECK(router.dispatched() == 1U);
  PQFW_CHECK(router.rejected() == 0U);

  const Result<FrameView> response = FrameCodec::decode(
      ConstByteSpan(response_buffer.data(), dispatched.value()));
  PQFW_CHECK(response.is_ok());
  PQFW_CHECK(response.value().kind == FrameKind::kResponse);
  PQFW_CHECK(response.value().sequence == 99U);
  PQFW_CHECK(response.value().payload.size() == 2U);
  PQFW_CHECK(response.value().payload[0] == 0xAAU);
  PQFW_CHECK(response.value().payload[1] == 0xBBU);

  // Unknown command id.
  request_buffer[12U + 2U] = 0xFFU;
  const usize unknown_length =
      build_frame(FrameKind::kRequest, 100U,
                  ConstByteSpan(request_payload.data(), request_payload.size()),
                  ByteSpan(request_buffer.data(), request_buffer.size()));
  PQFW_CHECK(unknown_length != 0U);
  request_buffer[12U + 2U] = 0x12U;
  request_buffer[12U + 3U] = 0xFFU;
  // Re-encode with the modified payload to keep the CRC valid.
  const std::array<u8, 4> unknown_payload{0x12U, 0xFFU, 0xAAU, 0xBBU};
  const usize unknown_frame =
      build_frame(FrameKind::kRequest, 100U,
                  ConstByteSpan(unknown_payload.data(), unknown_payload.size()),
                  ByteSpan(request_buffer.data(), request_buffer.size()));
  PQFW_CHECK(router
                 .process(ConstByteSpan(request_buffer.data(), unknown_frame),
                          ByteSpan(response_buffer.data(), response_buffer.size()))
                 .error() == pqfw::Error::kNotFound);
  PQFW_CHECK(router.rejected() == 1U);

  // Corrupt request frame.
  std::array<u8, 64> corrupt = request_buffer;
  corrupt[request_length - 1U] ^= 0xFFU;
  PQFW_CHECK(router
                 .process(ConstByteSpan(corrupt.data(), request_length),
                          ByteSpan(response_buffer.data(), response_buffer.size()))
                 .is_err());

  // Handler table capacity.
  CommandRouter full;
  for (u32 index = 0U; index < CommandRouter::kMaxHandlers; ++index) {
    PQFW_CHECK(full.register_handler(static_cast<pqfw::u16>(index), echo_handler,
                                     &calls)
                   .is_ok());
  }
  PQFW_CHECK(full.register_handler(0xFFFFU, echo_handler, &calls).is_err());
}
