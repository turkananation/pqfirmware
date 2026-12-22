#ifndef PQFirmware_COMMAND_ROUTER_HPP
#define PQFirmware_COMMAND_ROUTER_HPP

#include <cstddef>
#include <cstdint>

#include "pqfirmware/accelerator.hpp"
#include "pqfirmware/descriptor.hpp"
#include "pqfirmware/hal.hpp"
#include "pqfirmware/ring.hpp"
#include "pqfirmware/status.hpp"

namespace pqfirmware {

// Device-side command loop: consumes the H2D descriptor ring, validates
// integrity and sequence policy, executes kernel requests, and posts
// completions on the D2H ring.
//
// Policy:
// - a corrupt slot (CRC-32C mismatch) is discarded and latches a sticky fault;
// - a replayed sequence (<= last accepted) latches a sticky fault; a gap
//   (> last + 1) is rejected without latching;
// - while a fault is latched every request is refused until the host requests
//   zeroization and clears the latch;
// - a zeroize strobe discards queued H2D work and resets the sequence window;
// - the completion ring is checked before a descriptor is consumed, so a
//   completion is never dropped.
class CommandRouter {
 public:
  static constexpr std::uint32_t kWatchdogDisabled = 0U;

  enum class Outcome : std::uint8_t {
    kIdle = 0,
    kCompleted = 1,        // success completion posted
    kCompletedError = 2,   // failure completion posted
    kRejectedCrc = 3,      // corrupt slot discarded, fault latched
    kRejectedSequence = 4, // replay or gap rejected
    kBackpressure = 5,     // completion ring full
    kFaulted = 6,          // sticky fault, nothing accepted
    kZeroized = 7,         // zeroize strobe serviced
  };

  CommandRouter(SimulatedHal& hal, H2dRing& h2d, D2hRing& d2h) noexcept;
  CommandRouter(const CommandRouter&) = delete;
  CommandRouter& operator=(const CommandRouter&) = delete;
  CommandRouter(CommandRouter&&) = delete;
  CommandRouter& operator=(CommandRouter&&) = delete;
  ~CommandRouter() = default;

  // Services at most one event. Never blocks and never loops internally.
  [[nodiscard]] Outcome poll_one() noexcept;

  // Bounded request loop: at most `budget` iterations. Returns the number of
  // descriptors consumed (completed or rejected).
  [[nodiscard]] std::size_t poll(std::size_t budget) noexcept;

  [[nodiscard]] std::uint32_t last_sequence() const noexcept { return last_sequence_; }
  [[nodiscard]] std::uint32_t completed_count() const noexcept { return completed_count_; }
  [[nodiscard]] std::uint32_t rejected_count() const noexcept { return rejected_count_; }
  [[nodiscard]] std::uint32_t replay_count() const noexcept { return replay_count_; }
  [[nodiscard]] std::uint32_t gap_count() const noexcept { return gap_count_; }

  // Service-time watchdog model. Schema version 1 has no watchdog register;
  // this is host-simulation control. Zero disables it.
  void arm_watchdog(std::uint32_t ticks) noexcept;
  [[nodiscard]] bool watchdog_expired() const noexcept { return watchdog_expired_; }

 private:
  [[nodiscard]] Outcome post_completion(const Descriptor& descriptor,
                                        const Completion& completion) noexcept;

  SimulatedHal& hal_;
  H2dRing& h2d_;
  D2hRing& d2h_;
  KernelEngine engine_;
  std::uint32_t last_sequence_ = 0U;
  std::uint32_t completed_count_ = 0U;
  std::uint32_t rejected_count_ = 0U;
  std::uint32_t replay_count_ = 0U;
  std::uint32_t gap_count_ = 0U;
  std::uint32_t watchdog_limit_ = kWatchdogDisabled;
  std::uint32_t watchdog_ticks_ = 0U;
  bool watchdog_expired_ = false;
};

}  // namespace pqfirmware

#endif  // PQFirmware_COMMAND_ROUTER_HPP
