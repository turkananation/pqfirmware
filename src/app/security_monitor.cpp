#include "pqfw/app/security_monitor.hpp"

#include "pqfw/fault/fi_guards.hpp"

namespace pqfw {
namespace app {

ZeroizeFaultResponder::ZeroizeFaultResponder(fips::ZeroizeController& zeroizer,
                                             hal::IReset& reset,
                                             crypto::KeySlotTable& keys) noexcept
    : zeroizer_(zeroizer), reset_(reset), keys_(keys), handles_{}, count_(0U),
      zeroize_completed_(false), zeroize_failed_(false), attempts_(0U),
      retired_(0U), resets_(0U) {}

Result<void> ZeroizeFaultResponder::add_key_slot(u32 handle) noexcept {
  if (handle == 0U) {
    return Error::kInvalidArgument;
  }
  if (count_ >= handles_.size()) {
    return Error::kOutOfRange;
  }
  for (usize index = 0U; index < count_; ++index) {
    if (handles_[index] == handle) {
      return Error::kInvalidArgument;
    }
  }
  handles_[count_] = handle;
  ++count_;
  return {};
}

void ZeroizeFaultResponder::request_zeroize() noexcept {
  if (attempts_ != 0xFFFFFFFFU) {
    ++attempts_;
  }
  const Result<void> zeroized = zeroizer_.zeroize_all();
  if (zeroized.is_err() || !zeroizer_.is_zeroized()) {
    // Fail closed: no slot is retired and no zeroize reset is claimed.
    zeroize_failed_ = true;
    return;
  }
  for (usize index = 0U; index < count_; ++index) {
    if (keys_.retire(handles_[index]).is_ok()) {
      ++retired_;
    }
  }
  zeroize_completed_ = true;
}

void ZeroizeFaultResponder::request_reset() noexcept {
  if (resets_ != 0xFFFFFFFFU) {
    ++resets_;
  }
  if (zeroize_completed_) {
    static_cast<void>(reset_.request_zeroize_reset());
  } else {
    // A reset after a failed zeroize is not a zeroize reset. The platform is
    // expected to hold the device in reset rather than boot with secrets.
    static_cast<void>(reset_.request_system_reset());
  }
}

TamperMonitor::TamperMonitor(hal::ITamper& tamper,
                             fault::FaultHandler& faults) noexcept
    : tamper_(tamper), faults_(faults), events_(0U) {}

fault::FaultAction TamperMonitor::poll() noexcept {
  if (tamper_.status() == 0U) {
    return fault::FaultAction::kHalt;
  }
  if (events_ != 0xFFFFFFFFU) {
    ++events_;
  }
  fault::CfiTokenGuard token(fault::kFaultCfiInitial);
  token.step(fault::kFaultCfiStepDispatch);
  token.step(fault::kFaultCfiStepLatch);
  return faults_.handle(fault::FaultCode::kTamper, token.token());
}

}  // namespace app
}  // namespace pqfw
