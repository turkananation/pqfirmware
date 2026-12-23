#include "pqfw/app/attestation_service.hpp"

namespace pqfw {
namespace app {

Result<void> AttestationService::bind(const boot::MeasurementLog& log,
                                      boot::ISignatureSigner& signer,
                                      boot::IHashProvider& hash,
                                      u32 svn) noexcept {
  if (bound()) {
    return Error::kInvalidState;
  }
  log_ = &log;
  signer_ = &signer;
  hash_ = &hash;
  svn_ = svn;
  return {};
}

Result<u32> AttestationService::handle(ConstByteSpan request,
                                        ByteSpan response) noexcept {
  if (!bound() || signer_ == nullptr || hash_ == nullptr) {
    return Error::kNotInitialized;
  }
  if (quoted_) {
    return Error::kBusy;
  }
  if (request.size() != boot::kQuoteNonceBytes) {
    return Error::kInvalidLength;
  }
  if (!log_->sealed() || log_->count() == 0U) {
    return Error::kInvalidState;
  }
  const Result<usize> quote =
      boot::sign_quote(*log_, request, svn_, *hash_, *signer_, response);
  if (quote.is_err()) {
    return quote.error();
  }
  quoted_ = true;
  return static_cast<u32>(quote.value());
}

Result<u32> AttestationService::handle_command(void* context,
                                                ConstByteSpan request,
                                                ByteSpan response) noexcept {
  if (context == nullptr) {
    return Error::kInvalidArgument;
  }
  return static_cast<AttestationService*>(context)->handle(request, response);
}

Result<void> register_attestation_command(protocol::CommandRouter& router,
                                          AttestationService& service) noexcept {
  return router.register_handler(kCommandAttestQuote,
                                 &AttestationService::handle_command,
                                 &service);
}

}  // namespace app
}  // namespace pqfw
