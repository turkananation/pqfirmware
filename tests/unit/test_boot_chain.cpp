#include "pqfw/boot/boot_chain.hpp"

#include "pqfw/core/result.hpp"
#include "test_support.hpp"

namespace {

using pqfw::Error;
using pqfw::boot::BootChain;
using pqfw::boot::BootStage;

}  // namespace

void test_boot_chain_forward() {
  BootChain chain;
  PQFW_CHECK(chain.current() == BootStage::kBootRom);
  PQFW_CHECK(!chain.is_terminal());

  PQFW_CHECK(chain.advance(BootStage::kBootStage1).is_ok());
  PQFW_CHECK(chain.current() == BootStage::kBootStage1);
  PQFW_CHECK(!chain.is_terminal());

  PQFW_CHECK(chain.advance(BootStage::kBootStage2).is_ok());
  PQFW_CHECK(chain.current() == BootStage::kBootStage2);
  PQFW_CHECK(!chain.is_terminal());

  PQFW_CHECK(chain.advance(BootStage::kApplication).is_ok());
  PQFW_CHECK(chain.current() == BootStage::kApplication);
  PQFW_CHECK(chain.is_terminal());
}

void test_boot_chain_rejections() {
  // A stage may not be skipped.
  BootChain skipped;
  PQFW_CHECK(skipped.advance(BootStage::kBootStage2).error() ==
             Error::kInvalidState);
  PQFW_CHECK(skipped.advance(BootStage::kApplication).error() ==
             Error::kInvalidState);
  PQFW_CHECK(skipped.current() == BootStage::kBootRom);

  // A stage may not regress.
  BootChain regressed;
  PQFW_CHECK(regressed.advance(BootStage::kBootStage1).is_ok());
  PQFW_CHECK(regressed.advance(BootStage::kBootRom).error() ==
             Error::kInvalidState);
  PQFW_CHECK(regressed.current() == BootStage::kBootStage1);

  // Advancing twice to the same stage is rejected, not idempotent.
  BootChain repeated;
  PQFW_CHECK(repeated.advance(BootStage::kBootStage1).is_ok());
  PQFW_CHECK(repeated.advance(BootStage::kBootStage1).error() ==
             Error::kInvalidState);
  PQFW_CHECK(repeated.current() == BootStage::kBootStage1);

  // An out-of-range enum value is not a stage.
  BootChain unknown;
  PQFW_CHECK(unknown.advance(static_cast<BootStage>(0x7FU)).error() ==
             Error::kInvalidState);
  PQFW_CHECK(unknown.current() == BootStage::kBootRom);

  // Application is terminal: no forward or backward handoff is accepted.
  BootChain terminal;
  PQFW_CHECK(terminal.advance(BootStage::kBootStage1).is_ok());
  PQFW_CHECK(terminal.advance(BootStage::kBootStage2).is_ok());
  PQFW_CHECK(terminal.advance(BootStage::kApplication).is_ok());
  PQFW_CHECK(terminal.advance(BootStage::kApplication).error() ==
             Error::kInvalidState);
  PQFW_CHECK(terminal.advance(BootStage::kBootStage2).error() ==
             Error::kInvalidState);
  PQFW_CHECK(terminal.current() == BootStage::kApplication);
}
