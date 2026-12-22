#ifndef PQFW_BOOT_BOOT_STAGE_HPP
#define PQFW_BOOT_BOOT_STAGE_HPP

// Boot chain stage identifiers.
//
// The chain is fixed and strictly ordered: an earlier stage only hands off to
// the next one, and a stage never trusts its successor's header until it has
// been parsed and verified.

#include "pqfw/core/types.hpp"

namespace pqfw {
namespace boot {

enum class BootStage : u8 {
  kBootRom = 0,
  kBootStage1 = 1,
  kBootStage2 = 2,
  kApplication = 3,
};

constexpr bool is_valid_handoff(BootStage from, BootStage to) noexcept {
  switch (from) {
    case BootStage::kBootRom:
      return to == BootStage::kBootStage1;
    case BootStage::kBootStage1:
      return to == BootStage::kBootStage2;
    case BootStage::kBootStage2:
      return to == BootStage::kApplication;
    case BootStage::kApplication:
      return false;
  }
  return false;
}

}  // namespace boot
}  // namespace pqfw

#endif  // PQFW_BOOT_BOOT_STAGE_HPP
