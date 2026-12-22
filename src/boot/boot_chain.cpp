#include "pqfw/boot/boot_chain.hpp"

namespace pqfw {
namespace boot {

Result<void> BootChain::advance(BootStage next) noexcept {
  // is_valid_handoff already rejects skips, regressions, repeats, unknown
  // values and any handoff after Application.
  if (!is_valid_handoff(stage_, next)) {
    return Error::kInvalidState;
  }
  stage_ = next;
  return {};
}

}  // namespace boot
}  // namespace pqfw
