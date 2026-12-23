#ifndef PQFW_PROTOCOL_FRAME_STREAM_HPP
#define PQFW_PROTOCOL_FRAME_STREAM_HPP

// Byte-stream frame decoder for a serial transport.
//
// Accumulates bytes from a UART (or any byte stream) into the pqforge_hal
// transport v1 frame format, resynchronizes on the 0x50 0x46 ("PF") magic
// after garbage or a bad frame, and hands only fully validated frames (header,
// kind, reserved field, bounded payload length and CRC-32C) to the handler.
//
// Fixed buffer, no heap, no VLA. `push` never traps on hostile input and never
// reads outside the frame buffer; a rejected frame is counted and the decoder
// returns to synchronization.

#include <array>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/protocol/frame_codec.hpp"

namespace pqfw {
namespace protocol {

class FrameStreamDecoder {
 public:
  // Called with one complete, CRC-valid frame. A returned error is counted as
  // a handler failure; framing continues.
  using FrameHandler = Result<void> (*)(void* context,
                                        ConstByteSpan frame) noexcept;

  constexpr FrameStreamDecoder(FrameHandler handler, void* context) noexcept
      : handler_(handler),
        context_(context),
        buffer_{},
        length_(0U),
        expected_(0U),
        state_(State::kSyncHigh),
        accepted_(0U),
        rejected_(0U),
        discarded_(0U),
        handler_failures_(0U) {}
  constexpr FrameStreamDecoder() noexcept : FrameStreamDecoder(nullptr, nullptr) {}

  FrameStreamDecoder(const FrameStreamDecoder&) = delete;
  FrameStreamDecoder& operator=(const FrameStreamDecoder&) = delete;
  FrameStreamDecoder(FrameStreamDecoder&&) = delete;
  FrameStreamDecoder& operator=(FrameStreamDecoder&&) = delete;
  ~FrameStreamDecoder() = default;

  // Binds the handler after static (constant) initialization.
  void rebind(FrameHandler handler, void* context) noexcept {
    handler_ = handler;
    context_ = context;
  }

  // Consumes one byte. Complete valid frames invoke the handler exactly once.
  void push(u8 byte) noexcept;

  // Rejects a partial frame at end of stream and returns to synchronization.
  void flush() noexcept;

  [[nodiscard]] u32 accepted() const noexcept { return accepted_; }
  [[nodiscard]] u32 rejected() const noexcept { return rejected_; }
  [[nodiscard]] u32 discarded_bytes() const noexcept { return discarded_; }
  [[nodiscard]] u32 handler_failures() const noexcept { return handler_failures_; }

 private:
  enum class State : u8 {
    kSyncHigh = 0,  // looking for 0x50
    kSyncLow = 1,   // looking for 0x46
    kHeader = 2,    // collecting the 12-byte header
    kBody = 3,      // collecting payload + CRC
  };

  void reset() noexcept;
  [[nodiscard]] bool header_length_valid() noexcept;

  FrameHandler handler_;
  void* context_;
  std::array<u8, pqfw::kMaxFrameBytes> buffer_;
  usize length_;
  usize expected_;
  State state_;
  u32 accepted_;
  u32 rejected_;
  u32 discarded_;
  u32 handler_failures_;
};

}  // namespace protocol
}  // namespace pqfw

#endif  // PQFW_PROTOCOL_FRAME_STREAM_HPP
