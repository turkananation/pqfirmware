#ifndef PQFW_PROTOCOL_COMMAND_ROUTER_HPP
#define PQFW_PROTOCOL_COMMAND_ROUTER_HPP

// Bounded command dispatch over the transport frame codec.
//
// The command id is the first two payload bytes (big-endian). Handlers are a
// fixed table of plain function pointers: no virtual dispatch, no allocation.
// The response uses the same sequence number as the request.

#include <array>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/protocol/frame_codec.hpp"

namespace pqfw {
namespace protocol {

using CommandId = u16;

// Writes at most response_payload.size() bytes and returns the number
// written.
using CommandHandler = Result<u32> (*)(void* context,
                                      ConstByteSpan request_payload,
                                      ByteSpan response_payload) noexcept;

struct CommandEntry {
  CommandId id;
  CommandHandler handler;
  void* context;
  bool registered;
};

class CommandRouter {
 public:
  static constexpr usize kMaxHandlers = pqfw::kMaxCommands;

  constexpr CommandRouter() noexcept
      : entries_{}, count_(0U), dispatched_(0U), rejected_(0U) {}

  CommandRouter(const CommandRouter&) = delete;
  CommandRouter& operator=(const CommandRouter&) = delete;
  CommandRouter(CommandRouter&&) = delete;
  CommandRouter& operator=(CommandRouter&&) = delete;
  ~CommandRouter() = default;

  [[nodiscard]] Result<void> register_handler(CommandId id,
                                              CommandHandler handler,
                                              void* context) noexcept;

  // Decodes one request frame, dispatches it, and encodes the response frame
  // into `response_frame`. Returns the encoded response length.
  [[nodiscard]] Result<usize> process(ConstByteSpan request_frame,
                                     ByteSpan response_frame) noexcept;

  [[nodiscard]] u32 dispatched() const noexcept { return dispatched_; }
  [[nodiscard]] u32 rejected() const noexcept { return rejected_; }

 private:
  [[nodiscard]] Result<u32> dispatch(CommandId id, ConstByteSpan payload,
                                     ByteSpan response) noexcept;

  std::array<CommandEntry, kMaxHandlers> entries_;
  usize count_;
  u32 dispatched_;
  u32 rejected_;
};

}  // namespace protocol
}  // namespace pqfw

#endif  // PQFW_PROTOCOL_COMMAND_ROUTER_HPP
