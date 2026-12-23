#ifndef PQFW_APP_COMMAND_SESSION_HPP
#define PQFW_APP_COMMAND_SESSION_HPP

// Framed command session: byte-stream decoder -> replay window -> command
// router -> writer.
//
// This is the app-layer policy half of the transport. The BSP owns the UART
// registers and feeds received bytes in; responses go out through a writer
// hook. Built-in commands:
//
//   0x0001 echo     request body is copied to the response
//   0x0002 version  4 bytes: major, minor, patch, 0
//   0x0003 quote    32-byte nonce -> signed measured-boot quote
//
// Request frames pass a ReplayWindow before dispatch. The transport frame
// carries a 32-bit sequence and no epoch field, so the session supplies the
// epoch: the replay token is (epoch << 32) | sequence. A duplicate or a
// sequence older than the window is refused with no response.
//
// The session is default-constructed into static storage (constant
// initialization: no .init_array, no guard variable, no heap) and configured
// once at bring-up.

#include <array>

#include "pqfw/abi/pqcore_ffi.hpp"
#include "pqfw/app/attestation_service.hpp"
#include "pqfw/app/key_service_commands.hpp"
#include "pqfw/boot/measured_boot.hpp"
#include "pqfw/boot/pqcore_providers.hpp"
#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/pqcore_key_service.hpp"
#include "pqfw/protocol/command_router.hpp"
#include "pqfw/protocol/frame_stream.hpp"
#include "pqfw/protocol/replay_window.hpp"

namespace pqfw {
namespace app {

inline constexpr protocol::CommandId kCommandEcho = 0x0001U;
inline constexpr protocol::CommandId kCommandVersion = 0x0002U;

// Sign hook supplied by the BSP: returns the signature length written, or a
// negative value on failure. The BSP owns the key.
using TransportSignFn = i32 (*)(void* context, const u8* message,
                                u32 message_length, u8* signature_out,
                                u32 signature_capacity) noexcept;

struct SessionConfig {
  const abi::PqcoreEngineApi* engine;
  abi::PqcoreModule module;
  const QuoteSignerHooks* signer_hooks;  // null: quote fails closed
  ConstByteSpan measured_image;         // hashed into stage 1 when non-empty
  u32 image_svn;
  // Key commands are always registered; null bindings make them fail closed.
  crypto::PqcoreKeyService* key_service = nullptr;
  crypto::KeyVault* key_vault = nullptr;
};

class CommandSession {
 public:
  using Writer = void (*)(void* context, const u8* data, u32 length) noexcept;

  constexpr CommandSession() noexcept
      : router_(),
        decoder_(),
        replay_(),
        response_buffer_{},
        writer_(nullptr),
        writer_context_(nullptr),
        hash_(),
        log_(),
        signer_(),
        attestation_(),
        key_commands_(),
        responses_(0U),
        replayed_(0U),
        replay_epoch_(0U),
        initialized_(false) {}

  CommandSession(const CommandSession&) = delete;
  CommandSession& operator=(const CommandSession&) = delete;
  CommandSession(CommandSession&&) = delete;
  CommandSession& operator=(CommandSession&&) = delete;
  ~CommandSession() = default;

  // Binds the response writer and the frame handler. Safe to call once.
  void configure(Writer writer, void* writer_context) noexcept;

  // Registers the built-in commands, measures the boot image and binds the
  // attestation signer. `engine` must provide SHA3-256.
  [[nodiscard]] Result<void> initialize(const SessionConfig& config) noexcept;

  void feed(u8 byte) noexcept { decoder_.push(byte); }
  void feed_bytes(const u8* data, u32 length) noexcept;

  [[nodiscard]] u32 responses() const noexcept { return responses_; }
  [[nodiscard]] bool initialized() const noexcept { return initialized_; }
  // Zeroizes every key held by the session (reset/tamper path).
  void zeroize_secrets() noexcept { key_commands_.zeroize_all(); }
  // Transport epoch mixed into the replay token. The frame has no epoch
  // field, so a re-established transport sets it (default 0).
  void set_replay_epoch(u32 epoch) noexcept { replay_epoch_ = epoch; }
  [[nodiscard]] u32 replayed() const noexcept { return replayed_; }
  [[nodiscard]] const protocol::ReplayWindow& replay_window() const noexcept {
    return replay_;
  }
  [[nodiscard]] protocol::CommandRouter& router() noexcept { return router_; }
  [[nodiscard]] protocol::FrameStreamDecoder& decoder() noexcept {
    return decoder_;
  }

 private:
  static Result<void> on_frame(void* context, ConstByteSpan frame) noexcept;
  static Result<u32> echo_handler(void* context, ConstByteSpan request,
                                  ByteSpan response) noexcept;
  static Result<u32> version_handler(void* context, ConstByteSpan request,
                                     ByteSpan response) noexcept;

  protocol::CommandRouter router_;
  protocol::FrameStreamDecoder decoder_;
  protocol::ReplayWindow replay_;
  std::array<u8, pqfw::kMaxFrameBytes> response_buffer_;
  Writer writer_;
  void* writer_context_;
  boot::PqcoreHashProvider hash_;
  boot::MeasurementLog log_;
  FunctionSigner signer_;
  AttestationService attestation_;
  KeyServiceCommands key_commands_;
  u32 responses_;
  u32 replayed_;
  u32 replay_epoch_;
  bool initialized_;
};

}  // namespace app
}  // namespace pqfw

#endif  // PQFW_APP_COMMAND_SESSION_HPP
