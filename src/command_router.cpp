#include "pqfirmware/command_router.hpp"

namespace pqfirmware {

CommandRouter::CommandRouter(SimulatedHal& hal, H2dRing& h2d, D2hRing& d2h) noexcept
    : hal_(hal), h2d_(h2d), d2h_(d2h), engine_(hal) {}

CommandRouter::Outcome CommandRouter::post_completion(const Descriptor& descriptor,
                                                       const Completion& completion) noexcept {
  Completion to_post = completion;
  if (!is_ok(validate_completion(to_post))) {
    to_post = Completion{};
    to_post.sequence = descriptor.sequence;
    to_post.status = static_cast<std::int32_t>(Status::kInternal);
  }
  if (d2h_.push(to_post) != RingResult::kOk) {
    hal_.latch_fault(FaultCode::kCompletionRing);
    return Outcome::kBackpressure;
  }
  if ((descriptor.flags & kFlagIrq) != 0U) {
    hal_.raise_irq(hal_regs::kIrqDone);
  }
  if (to_post.status == 0) {
    ++completed_count_;
    return Outcome::kCompleted;
  }
  ++rejected_count_;
  return Outcome::kCompletedError;
}

CommandRouter::Outcome CommandRouter::poll_one() noexcept {
  // Zeroization is serviced even while a fault is latched, and queued work is
  // discarded because it predates the zeroize request.
  if (hal_.consume_zeroize_strobe()) {
    static_cast<void>(h2d_.discard_all());
    last_sequence_ = 0U;
    watchdog_ticks_ = 0U;
    return Outcome::kZeroized;
  }
  if (hal_.fault() != 0U) {
    return Outcome::kFaulted;
  }
  if (d2h_.full()) {
    return Outcome::kBackpressure;
  }
  if (watchdog_limit_ != kWatchdogDisabled) {
    ++watchdog_ticks_;
    if (watchdog_ticks_ > watchdog_limit_) {
      watchdog_expired_ = true;
      hal_.latch_fault(FaultCode::kWatchdog);
      return Outcome::kFaulted;
    }
  }

  Descriptor descriptor{};
  const RingResult result = h2d_.pop(descriptor);
  if (result == RingResult::kEmpty) {
    return Outcome::kIdle;
  }
  if (result == RingResult::kCorrupt) {
    static_cast<void>(h2d_.discard_head());
    hal_.latch_fault(FaultCode::kDescriptorCrc);
    return Outcome::kRejectedCrc;
  }
  if (result != RingResult::kOk) {
    return Outcome::kBackpressure;
  }

  // Sequence policy: exactly last + 1.
  if (last_sequence_ == UINT32_MAX) {
    hal_.latch_fault(FaultCode::kDescriptorSequence);
    return Outcome::kRejectedSequence;
  }
  const std::uint32_t expected = last_sequence_ + 1U;
  if (descriptor.sequence <= last_sequence_) {
    ++replay_count_;
    hal_.latch_fault(FaultCode::kDescriptorSequence);
    return Outcome::kRejectedSequence;
  }
  if (descriptor.sequence != expected) {
    ++gap_count_;
    return Outcome::kRejectedSequence;
  }
  last_sequence_ = descriptor.sequence;

  const Status validity = validate_descriptor(descriptor);
  if (!is_ok(validity)) {
    Completion completion{};
    completion.sequence = descriptor.sequence;
    completion.status = static_cast<std::int32_t>(validity);
    return post_completion(descriptor, completion);
  }
  if (descriptor.key_handle > SimulatedHal::kKeySlots) {
    Completion completion{};
    completion.sequence = descriptor.sequence;
    completion.status = static_cast<std::int32_t>(Status::kInvalidArgument);
    return post_completion(descriptor, completion);
  }

  Completion completion{};
  const Status status = engine_.execute(descriptor, completion);
  if (!is_ok(status)) {
    hal_.latch_fault(FaultCode::kEngine);
    Completion failure{};
    failure.sequence = descriptor.sequence;
    failure.status = static_cast<std::int32_t>(status);
    return post_completion(descriptor, failure);
  }
  return post_completion(descriptor, completion);
}

std::size_t CommandRouter::poll(std::size_t budget) noexcept {
  std::size_t consumed = 0U;
  for (std::size_t step = 0U; step < budget; ++step) {
    const Outcome outcome = poll_one();
    switch (outcome) {
      case Outcome::kCompleted:
      case Outcome::kCompletedError:
      case Outcome::kRejectedCrc:
      case Outcome::kRejectedSequence:
        ++consumed;
        break;
      case Outcome::kIdle:
      case Outcome::kBackpressure:
      case Outcome::kFaulted:
      case Outcome::kZeroized:
        return consumed;
    }
  }
  return consumed;
}

void CommandRouter::arm_watchdog(std::uint32_t ticks) noexcept {
  watchdog_limit_ = ticks;
  watchdog_ticks_ = 0U;
  watchdog_expired_ = false;
}

}  // namespace pqfirmware
