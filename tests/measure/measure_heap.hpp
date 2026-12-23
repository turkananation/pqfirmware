#ifndef PQFW_MEASURE_HEAP_HPP
#define PQFW_MEASURE_HEAP_HPP

// Heap accounting for the measurement harness (measure_heap.cpp).
//
// The allocator entry points are wrapped at link time (-Wl,--wrap=malloc ...)
// and counted in a separate translation unit so the optimizer cannot fold the
// counters into the measured code. A counter of zero therefore means the
// operation really made no allocation through the wrapped symbols, not that
// the compiler assumed it.

#include <cstddef>

namespace pqfw_measure {

// Takes the current live bytes as the new baseline and peak origin.
void heap_reset() noexcept;

// Peak in-use bytes above the baseline since heap_reset().
std::size_t heap_peak_delta() noexcept;

// Net in-use bytes above the baseline after the operation finished.
std::size_t heap_net_delta() noexcept;

std::size_t heap_live() noexcept;

}  // namespace pqfw_measure

#endif  // PQFW_MEASURE_HEAP_HPP
