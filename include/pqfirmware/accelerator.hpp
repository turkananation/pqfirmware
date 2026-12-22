#ifndef PQFirmware_ACCELERATOR_HPP
#define PQFirmware_ACCELERATOR_HPP

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include "pqfirmware/descriptor.hpp"
#include "pqfirmware/hal.hpp"
#include "pqfirmware/ring.hpp"
#include "pqfirmware/status.hpp"

namespace pqfirmware {

// Deterministic, NON-cryptographic kernel model. It applies the same structural
// rules as the HAL contract and a documented invertible word transform over the
// shared-I/O window. It is not an algorithm and makes no cryptographic claim.
class KernelEngine {
 public:
  explicit KernelEngine(SimulatedHal& hal) noexcept : hal_(hal) {}

  [[nodiscard]] Status execute(const Descriptor& descriptor,
                               Completion& completion) noexcept;

  // Exposed so tests can compute the expected transform without duplicating
  // the constants. Not a cryptographic function.
  [[nodiscard]] static std::uint32_t transform(Opcode opcode, std::uint32_t value) noexcept;

 private:
  SimulatedHal& hal_;
};

// Bounded descriptor queue in front of the kernel engine. Kept for the
// queue-level tests; the full host-sim path is CommandRouter.
class SimulatedAccelerator {
 public:
  static constexpr std::size_t kQueueDepth = 8U;
  static constexpr std::uint32_t kSharedIoBytes = hal_regs::kSharedIoBytes;

  explicit SimulatedAccelerator(SimulatedHal& hal) noexcept;

  SimulatedAccelerator(const SimulatedAccelerator&) = delete;
  SimulatedAccelerator& operator=(const SimulatedAccelerator&) = delete;
  SimulatedAccelerator(SimulatedAccelerator&&) = delete;
  SimulatedAccelerator& operator=(SimulatedAccelerator&&) = delete;
  ~SimulatedAccelerator() = default;

  // Validates and enqueues one descriptor. The sequence number advances only
  // when the descriptor is accepted.
  [[nodiscard]] Status submit(const Descriptor& descriptor) noexcept;

  // Executes the oldest descriptor and posts its completion. Refuses to run
  // when the completion ring is full, so no completion is ever dropped.
  [[nodiscard]] Status step() noexcept;

  [[nodiscard]] bool pop_completion(Completion& out) noexcept;
  [[nodiscard]] std::size_t pending() const noexcept;
  [[nodiscard]] std::size_t completed() const noexcept;
  [[nodiscard]] std::uint32_t next_sequence() const noexcept;

 private:
  SimulatedHal& hal_;
  KernelEngine engine_;
  std::array<std::atomic<std::uint32_t>, kQueueDepth * H2dRing::kWords> pending_storage_{};
  std::array<std::atomic<std::uint32_t>, kQueueDepth * D2hRing::kWords> completed_storage_{};
  SpscRing<Descriptor, kQueueDepth> pending_;
  SpscRing<Completion, kQueueDepth> completed_;
  std::uint32_t next_sequence_ = 1U;
};

}  // namespace pqfirmware

#endif  // PQFirmware_ACCELERATOR_HPP
