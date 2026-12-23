#include "pqfw/app/command_session.hpp"

namespace pqfw {
namespace app {

void CommandSession::configure(Writer writer, void* writer_context) noexcept {
  writer_ = writer;
  writer_context_ = writer_context;
  decoder_.rebind(&CommandSession::on_frame, this);
}

void CommandSession::feed_bytes(const u8* data, u32 length) noexcept {
  for (u32 index = 0U; index < length; ++index) {
    feed(data[index]);
  }
}

Result<void> CommandSession::on_frame(void* context,
                                       ConstByteSpan frame) noexcept {
  auto* session = static_cast<CommandSession*>(context);

  // The decoder already validated structure and CRC; decode re-reads the
  // sequence so the replay policy sees the validated value, never a guess.
  const Result<protocol::FrameView> view = protocol::FrameCodec::decode(frame);
  if (view.is_err()) {
    return view.error();
  }
  if (view.value().kind == protocol::FrameKind::kRequest) {
    const u64 token =
        (static_cast<u64>(session->replay_epoch_) << 32U) |
        static_cast<u64>(view.value().sequence);
    const protocol::ReplayWindow::Outcome outcome = session->replay_.accept(token);
    if (outcome != protocol::ReplayWindow::Outcome::kAccepted) {
      if (session->replayed_ != 0xFFFFFFFFU) {
        ++session->replayed_;
      }
      return outcome == protocol::ReplayWindow::Outcome::kTooOld
                 ? Error::kRollback
                 : Error::kReplay;
    }
  }

  const Result<usize> response_length =
      session->router_.process(frame, ByteSpan(session->response_buffer_.data(),
                                               session->response_buffer_.size()));
  if (response_length.is_err()) {
    return response_length.error();
  }
  if (session->writer_ != nullptr) {
    session->writer_(session->writer_context_,
                     session->response_buffer_.data(),
                     static_cast<u32>(response_length.value()));
  }
  ++session->responses_;
  return {};
}

Result<u32> CommandSession::echo_handler(void* context, ConstByteSpan request,
                                          ByteSpan response) noexcept {
  static_cast<void>(context);
  const usize count = min_value(request.size(), response.size());
  for (usize index = 0U; index < count; ++index) {
    response[index] = request[index];
  }
  return static_cast<u32>(count);
}

Result<u32> CommandSession::version_handler(void* context,
                                             ConstByteSpan request,
                                             ByteSpan response) noexcept {
  static_cast<void>(context);
  static_cast<void>(request);
  if (response.size() < 4U) {
    return Error::kInvalidLength;
  }
  response[0] = static_cast<u8>(pqfw::kFirmwareVersionMajor);
  response[1] = static_cast<u8>(pqfw::kFirmwareVersionMinor);
  response[2] = static_cast<u8>(pqfw::kFirmwareVersionPatch);
  response[3] = 0U;
  return 4U;
}

Result<void> CommandSession::initialize(const SessionConfig& config) noexcept {
  if (initialized_) {
    return Error::kInvalidState;
  }
  if (config.engine == nullptr) {
    return Error::kInvalidArgument;
  }
  hash_.rebind(*config.engine, config.module);
  Result<void> registered =
      router_.register_handler(kCommandEcho, &echo_handler, nullptr);
  if (registered.is_err()) {
    return registered;
  }
  registered = router_.register_handler(kCommandVersion, &version_handler,
                                        nullptr);
  if (registered.is_err()) {
    return registered;
  }
  registered = register_attestation_command(router_, attestation_);
  if (registered.is_err()) {
    return registered;
  }
  registered = key_commands_.register_commands(router_);
  if (registered.is_err()) {
    return registered;
  }
  if (config.key_service != nullptr && config.key_vault != nullptr) {
    const Result<void> keys_bound =
        key_commands_.bind(*config.key_service, *config.key_vault);
    if (keys_bound.is_err()) {
      return keys_bound;
    }
  }
  if (config.signer_hooks != nullptr) {
    signer_.rebind(*config.signer_hooks);
  }
  const Result<void> bound =
      attestation_.bind(log_, signer_, hash_, config.image_svn);
  if (bound.is_err()) {
    return bound;
  }
  if (!config.measured_image.empty()) {
    const Result<void> measured =
        log_.extend(1U, config.measured_image, hash_);
    if (measured.is_err()) {
      return measured;
    }
    const Result<void> sealed = log_.seal();
    if (sealed.is_err()) {
      return sealed;
    }
  }
  initialized_ = true;
  return {};
}

}  // namespace app
}  // namespace pqfw

// ---------------------------------------------------------------------------
// BSP-facing C entry points. The BSP owns the UART and the signer key; this
// layer owns framing, dispatch and the quote policy.
// ---------------------------------------------------------------------------

namespace {

pqfw::app::CommandSession g_session;  // constant-initialized static storage

// Secret storage of the command-session key vault. The vault object keeps only
// metadata; this array is the only place secret bytes live and it is linked
// into the CSP region. It is a plain byte array, so it is zero-initialized at
// load time with no dynamic initializer.
alignas(16) pqfw::u8 g_vault_storage[pqfw::crypto::KeyVault::kStorageBytes]
    __attribute__((section(".csp_ram")));
pqfw::crypto::KeySlotTable g_key_slots;
pqfw::crypto::KeyVault g_key_vault(
    g_key_slots, pqfw::ByteSpan(g_vault_storage, sizeof(g_vault_storage)));
pqfw::crypto::PqcoreKeyService g_key_service;

struct SignerBridge {
  pqfw::app::TransportSignFn sign;
  void* context;
};

SignerBridge g_bridge{nullptr, nullptr};
pqfw::app::QuoteSignerHooks g_hooks{};
bool g_configured = false;

pqfw::Result<pqfw::u32> bridge_sign(void* context, pqfw::ConstByteSpan message,
                                   pqfw::ByteSpan signature_out) noexcept {
  auto* bridge = static_cast<SignerBridge*>(context);
  if (bridge->sign == nullptr) {
    return pqfw::Error::kNotInitialized;
  }
  const pqfw::i32 written = bridge->sign(
      bridge->context, message.data(), static_cast<pqfw::u32>(message.size()),
      signature_out.data(), static_cast<pqfw::u32>(signature_out.size()));
  if (written < 0) {
    return pqfw::Error::kAuthenticationFailed;
  }
  if (static_cast<pqfw::usize>(written) > signature_out.size()) {
    return pqfw::Error::kInternal;
  }
  return static_cast<pqfw::u32>(written);
}

}  // namespace

// The transport signer is LMS: it is the only in-tree platform signer (RV32),
// and LMS is what fits the 64 KiB stack. A platform that signs differently
// would extend this entry point rather than overload the algorithm here.
extern "C" int pqfw_app_transport_init(
    const pqfw::abi::PqcoreEngineApi* engine, pqfw::abi::PqcoreModule module,
    pqfw::app::CommandSession::Writer write, void* write_context,
    pqfw::app::TransportSignFn sign, void* sign_context,
    const pqfw::u8* measured_image, pqfw::u32 measured_length,
    pqfw::u32 image_svn) {
  if (engine == nullptr || write == nullptr || g_configured) {
    return static_cast<int>(pqfw::Error::kInvalidArgument);
  }
  g_bridge.sign = sign;
  g_bridge.context = sign_context;
  g_hooks.algorithm = pqfw::boot::SignatureAlgorithm::kLms;
  g_hooks.sign = (sign == nullptr) ? nullptr : &bridge_sign;
  g_hooks.context = &g_bridge;

  const pqfw::Result<void> keys_bound =
      g_key_service.bind(*engine, module, g_key_vault);
  if (keys_bound.is_err()) {
    return static_cast<int>(keys_bound.error());
  }
  // .csp_ram is NOLOAD: never inherit bytes from a previous boot.
  g_key_vault.scrub();

  g_session.configure(write, write_context);
  const pqfw::app::SessionConfig config{
      engine,
      module,
      (sign == nullptr) ? nullptr : &g_hooks,
      pqfw::ConstByteSpan(measured_image, measured_length),
      image_svn,
      &g_key_service,
      &g_key_vault};
  const pqfw::Result<void> initialized = g_session.initialize(config);
  if (initialized.is_err()) {
    return static_cast<int>(initialized.error());
  }
  g_configured = true;
  return 0;
}

extern "C" void pqfw_app_transport_feed(const pqfw::u8* data,
                                        pqfw::u32 length) {
  if (data == nullptr) {
    return;
  }
  g_session.feed_bytes(data, length);
}

extern "C" pqfw::u32 pqfw_app_transport_responses() {
  return g_session.responses();
}

// Reset/tamper hook: zeroizes every key the session holds. A BSP reset path
// calls this before requesting the reset.
extern "C" void pqfw_app_transport_zeroize() { g_session.zeroize_secrets(); }
