#ifndef PQFW_BOOT_BOOT_CHAIN_HPP
#define PQFW_BOOT_BOOT_CHAIN_HPP

// Explicit boot-chain state machine.
//
// BootStage names the fixed boot sequence and is_valid_handoff defines the
// only legal edge between two stages. BootChain tracks where the firmware is
// in that sequence: it starts in BootRom, accepts exactly the documented
// successor once, and is terminal in Application. Skips, regressions,
// repeated stages and unknown stage values are rejected without changing the
// state.

#include "pqfw/boot/boot_stage.hpp"
#include "pqfw/core/result.hpp"

namespace pqfw {
namespace boot {

class BootChain {
 public:
  constexpr BootChain() noexcept : stage_(BootStage::kBootRom) {}

  // Current stage; BootRom until the first accepted handoff.
  [[nodiscard]] constexpr BootStage current() const noexcept { return stage_; }

  // True once the chain reached Application; no further handoff is valid.
  [[nodiscard]] constexpr bool is_terminal() const noexcept {
    return stage_ == BootStage::kApplication;
  }

  // Accepts only is_valid_handoff(current(), next). A rejected handoff leaves
  // the chain unchanged and returns Error::kInvalidState.
  [[nodiscard]] Result<void> advance(BootStage next) noexcept;

 private:
  BootStage stage_;
};

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_BOOT_CHAIN_HPP
