#ifndef PQFW_APP_SECURITY_MONITOR_HPP
#define PQFW_APP_SECURITY_MONITOR_HPP

// Tamper and fault response wiring.
//
// The BSP owns the tamper source (hal::ITamper); the fault layer owns the CFI
// guarded dispatch and declares IFaultResponder; the FIPS layer owns the
// zeroize walk. This app-layer module is the only place that binds them:
//
//   tamper source -> TamperMonitor -> FaultHandler -> ZeroizeFaultResponder
//                  -> ZeroizeController (RAM secrets) + KeySlotTable (slots)
//                  -> reset request
//
// A failed zeroize is never reported as a zeroize reset, and the key slots
// are retired only after the RAM walk verified every region.

#include <array>

#include "pqfw/config.hpp"
#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/crypto/key_slot_table.hpp"
#include "pqfw/fault/fault_handler.hpp"
#include "pqfw/fips/zeroize_controller.hpp"
#include "pqfw/hal/i_reset.hpp"
#include "pqfw/hal/i_tamper.hpp"

namespace pqfw {
namespace app {

class ZeroizeFaultResponder final : public fault::IFaultResponder {
 public:
  ZeroizeFaultResponder(fips::ZeroizeController& zeroizer, hal::IReset& reset,
                        crypto::KeySlotTable& keys) noexcept;

  ZeroizeFaultResponder(const ZeroizeFaultResponder&) = delete;
  ZeroizeFaultResponder& operator=(const ZeroizeFaultResponder&) = delete;
  ZeroizeFaultResponder(ZeroizeFaultResponder&&) = delete;
  ZeroizeFaultResponder& operator=(ZeroizeFaultResponder&&) = delete;
  ~ZeroizeFaultResponder() = default;

  // Registers a key-slot handle that must be retired after zeroization. The
  // journal MAC key is one such slot: retiring it makes the MAC unusable.
  [[nodiscard]] Result<void> add_key_slot(u32 handle) noexcept;

  void request_zeroize() noexcept override;
  void request_reset() noexcept override;

  [[nodiscard]] bool zeroize_completed() const noexcept { return zeroize_completed_; }
  [[nodiscard]] bool zeroize_failed() const noexcept { return zeroize_failed_; }
  [[nodiscard]] u32 zeroize_attempts() const noexcept { return attempts_; }
  [[nodiscard]] u32 retired_slots() const noexcept { return retired_; }
  [[nodiscard]] u32 reset_requests() const noexcept { return resets_; }
  [[nodiscard]] usize tracked_slots() const noexcept { return count_; }

 private:
  fips::ZeroizeController& zeroizer_;
  hal::IReset& reset_;
  crypto::KeySlotTable& keys_;
  std::array<u32, pqfw::kMaxKeySlots> handles_{};
  usize count_;
  bool zeroize_completed_;
  bool zeroize_failed_;
  u32 attempts_;
  u32 retired_;
  u32 resets_;
};

class TamperMonitor {
 public:
  TamperMonitor(hal::ITamper& tamper, fault::FaultHandler& faults) noexcept;

  TamperMonitor(const TamperMonitor&) = delete;
  TamperMonitor& operator=(const TamperMonitor&) = delete;
  TamperMonitor(TamperMonitor&&) = delete;
  TamperMonitor& operator=(TamperMonitor&&) = delete;
  ~TamperMonitor() = default;

  // Reads the tamper latch. A live source is dispatched through the CFI token
  // chain as FaultCode::kTamper; no source means kHalt (nothing happened).
  [[nodiscard]] fault::FaultAction poll() noexcept;

  [[nodiscard]] u32 events() const noexcept { return events_; }

 private:
  hal::ITamper& tamper_;
  fault::FaultHandler& faults_;
  u32 events_;
};

}  // namespace app
}  // namespace pqfw

#endif  // PQFW_APP_SECURITY_MONITOR_HPP
