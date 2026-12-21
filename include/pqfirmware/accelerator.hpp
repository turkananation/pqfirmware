#ifndef PQFirmware_ACCELERATOR_HPP
#define PQFirmware_ACCELERATOR_HPP

#include <cstddef>
#include <cstdint>

#include "pqfirmware/descriptor.hpp"
#include "pqfirmware/hal.hpp"
#include "pqfirmware/ring.hpp"
#include "pqfirmware/status.hpp"

namespace pqfirmware {

// Descriptor/completion boundary around a deterministic, NON-cryptographic
// simulated engine. It checks the same structural rules as the HAL contract:
// monotonic sequence, known opcode, zero reserved fields, aligned in-window
// addresses, and bounded lengths.
class SimulatedAccelerator {
 public:
  static constexpr std::size_t kQueueDepth = 8U;
  static constexpr std::uint32_t kSharedIoBytes =
      static_cast<std::uint32_t>(SimulatedHal::kSharedIoWords) * 4U;

  explicit SimulatedAccelerator(SimulatedHal& hal) noexcept : hal_(hal) {}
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
  [[nodiscard]] Status validate(const Descriptor& descriptor) const noexcept;
  [[nodiscard]] Status execute(const Descriptor& descriptor,
                               Completion& completion) noexcept;
  [[nodiscard]] static std::uint32_t rotate_left(std::uint32_t value,
                                                std::uint32_t amount) noexcept;

  SimulatedHal& hal_;
  Ring<Descriptor, kQueueDepth> pending_{};
  Ring<Completion, kQueueDepth> completed_{};
  std::uint32_t next_sequence_ = 1U;
};

}  // namespace pqfirmware

#endif  // PQFirmware_ACCELERATOR_HPP
