// libFuzzer target for the UART frame stream decoder and frame codec.
//
// Any bytes are a valid UART stream. The decoder must never read outside its
// buffer, never accept a frame the codec then rejects, and never lose sync
// permanently. A violated invariant is a real bug, so it traps - the fuzzer
// reports it as a crash.
//
// Build (from the repository root):
//   clang++ -std=c++17 -O1 -g -Iinclude -fsanitize=fuzzer,address,undefined \
//     -fno-sanitize-recover=all src/protocol/frame_stream.cpp \
//     src/protocol/frame_codec.cpp tools/fuzz/fuzz_frame_stream.cpp \
//     -o build-pqfw/fuzz_frame_stream

#include <cstddef>
#include <cstdint>

#include "pqfw/protocol/frame_codec.hpp"
#include "pqfw/protocol/frame_stream.hpp"

namespace {

struct Counters {
  unsigned handled = 0U;
};

pqfw::Result<void> on_frame(void* context, pqfw::ConstByteSpan frame) noexcept {
  auto* counters = static_cast<Counters*>(context);
  const pqfw::Result<pqfw::protocol::FrameView> view =
      pqfw::protocol::FrameCodec::decode(frame);
  if (view.is_err()) {
    __builtin_trap();  // the stream decoder accepted what the codec rejects
  }
  ++counters->handled;
  return {};
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                     std::size_t size) {
  Counters counters;
  pqfw::protocol::FrameStreamDecoder decoder(&on_frame, &counters);
  for (std::size_t index = 0U; index < size; ++index) {
    decoder.push(static_cast<pqfw::u8>(data[index]));
  }
  decoder.flush();
  if (decoder.accepted() < counters.handled) {
    __builtin_trap();  // a handler ran for a frame the decoder did not accept
  }
  if (decoder.handler_failures() != 0U) {
    __builtin_trap();  // the handler never fails, so this counter must stay 0
  }
  return 0;
}
