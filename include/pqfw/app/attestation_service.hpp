#ifndef PQFW_APP_ATTESTATION_SERVICE_HPP
#define PQFW_APP_ATTESTATION_SERVICE_HPP

// Transport command that returns a signed measured-boot quote.
//
// The protocol layer owns framing and dispatch; this app-layer service owns
// the policy: the log must be sealed, the nonce must be exactly 32 bytes, and
// at most one quote is produced per boot. The one-quote latch matters for the
// RV32 LMS signer, whose leaf index is not durable yet: signing twice with the
// same leaf would undermine a stateful key. (ML-DSA is stateless, but the
// policy is uniform.)
//
// Request payload (after the 2-byte command id): 32-byte nonce.
// Response payload: signed quote (quote body || signature).
//
// The service is default-constructed into static storage and bound once at
// bring-up (`bind`), so no dynamic initialization or heap is involved.

#include "pqfw/boot/attestation.hpp"
#include "pqfw/boot/measured_boot.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/protocol/command_router.hpp"

namespace pqfw {
namespace app {

inline constexpr protocol::CommandId kCommandAttestQuote = 0x0003U;

// Platform signer hooks: plain function pointers, like the pqcore engine
// table, so a BSP can supply a signer without the app layer including BSP
// headers. `sign` returns the signature length written.
struct QuoteSignerHooks {
  boot::SignatureAlgorithm algorithm;
  Result<u32> (*sign)(void* context, ConstByteSpan message,
                     ByteSpan signature_out) noexcept;
  void* context;
};

// ISignatureSigner over a hook table; fails closed on a null hook.
class FunctionSigner final : public boot::ISignatureSigner {
 public:
  constexpr FunctionSigner() noexcept : hooks_{} {}
  constexpr explicit FunctionSigner(const QuoteSignerHooks& hooks) noexcept
      : hooks_(hooks) {}

  void rebind(const QuoteSignerHooks& hooks) noexcept { hooks_ = hooks; }

  [[nodiscard]] boot::SignatureAlgorithm algorithm() const noexcept override {
    return hooks_.algorithm;
  }

  [[nodiscard]] Result<u32> sign(ConstByteSpan message,
                                ByteSpan signature_out) noexcept override {
    if (hooks_.sign == nullptr) {
      return Error::kNotInitialized;
    }
    return hooks_.sign(hooks_.context, message, signature_out);
  }

 private:
  QuoteSignerHooks hooks_;
};

class AttestationService {
 public:
  constexpr AttestationService() noexcept
      : log_(nullptr), signer_(nullptr), hash_(nullptr), svn_(0U),
        quoted_(false) {}

  AttestationService(const AttestationService&) = delete;
  AttestationService& operator=(const AttestationService&) = delete;
  AttestationService(AttestationService&&) = delete;
  AttestationService& operator=(AttestationService&&) = delete;
  ~AttestationService() = default;

  // One-time binding at bring-up. A second bind is a state error.
  [[nodiscard]] Result<void> bind(const boot::MeasurementLog& log,
                                 boot::ISignatureSigner& signer,
                                 boot::IHashProvider& hash, u32 svn) noexcept;

  [[nodiscard]] Result<u32> handle(ConstByteSpan request,
                                  ByteSpan response) noexcept;

  // CommandHandler-compatible trampoline; `context` is the service.
  [[nodiscard]] static Result<u32> handle_command(
      void* context, ConstByteSpan request, ByteSpan response) noexcept;

  [[nodiscard]] bool bound() const noexcept { return log_ != nullptr; }
  [[nodiscard]] bool quoted() const noexcept { return quoted_; }

 private:
  const boot::MeasurementLog* log_;
  boot::ISignatureSigner* signer_;
  boot::IHashProvider* hash_;
  u32 svn_;
  bool quoted_;
};

// Registers the quote command on `router` with `service` as its context.
[[nodiscard]] Result<void> register_attestation_command(
    protocol::CommandRouter& router, AttestationService& service) noexcept;

}  // namespace app
}  // namespace pqfw

#endif  // PQFW_APP_ATTESTATION_SERVICE_HPP
