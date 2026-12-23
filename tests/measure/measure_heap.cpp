// Heap accounting for the measurement harness.
//
// This translation unit exists so the wrapped allocator entry points and the
// counters they update are opaque to the optimizer of the measuring code (no
// LTO). Any allocation made by the linked static objects - PQCore and the
// harness - through malloc/calloc/realloc/free/posix_memalign/aligned_alloc is
// observed; allocations made inside shared libraries are not routed through
// the wrap.

#include "measure_heap.hpp"

#include <malloc.h>

namespace {

std::size_t g_live = 0U;
std::size_t g_peak = 0U;
std::size_t g_baseline = 0U;

void account_alloc(void* pointer) noexcept {
  if (pointer == nullptr) {
    return;
  }
  g_live += malloc_usable_size(pointer);
  if (g_live > g_peak) {
    g_peak = g_live;
  }
}

void account_free(void* pointer) noexcept {
  if (pointer == nullptr) {
    return;
  }
  const std::size_t size = malloc_usable_size(pointer);
  g_live = (size <= g_live) ? (g_live - size) : 0U;
}

}  // namespace

namespace pqfw_measure {

void heap_reset() noexcept {
  g_baseline = g_live;
  g_peak = g_live;
}

std::size_t heap_peak_delta() noexcept { return g_peak - g_baseline; }

std::size_t heap_net_delta() noexcept {
  return (g_live >= g_baseline) ? (g_live - g_baseline) : 0U;
}

std::size_t heap_live() noexcept { return g_live; }

}  // namespace pqfw_measure

extern "C" {
void* __real_malloc(std::size_t size);
void* __real_calloc(std::size_t count, std::size_t size);
void* __real_realloc(void* pointer, std::size_t size);
void __real_free(void* pointer);
int __real_posix_memalign(void** out, std::size_t alignment, std::size_t size);
void* __real_aligned_alloc(std::size_t alignment, std::size_t size);

void* __wrap_malloc(std::size_t size) {
  void* pointer = __real_malloc(size);
  account_alloc(pointer);
  return pointer;
}

void* __wrap_calloc(std::size_t count, std::size_t size) {
  void* pointer = __real_calloc(count, size);
  account_alloc(pointer);
  return pointer;
}

void* __wrap_realloc(void* pointer, std::size_t size) {
  const std::size_t old_size =
      (pointer != nullptr) ? malloc_usable_size(pointer) : 0U;
  void* replaced = __real_realloc(pointer, size);
  if (replaced != nullptr) {
    g_live = (g_live >= old_size) ? (g_live - old_size) : 0U;
    account_alloc(replaced);
  }
  return replaced;
}

void __wrap_free(void* pointer) {
  account_free(pointer);
  __real_free(pointer);
}

int __wrap_posix_memalign(void** out, std::size_t alignment, std::size_t size) {
  const int result = __real_posix_memalign(out, alignment, size);
  if (result == 0) {
    account_alloc(*out);
  }
  return result;
}

void* __wrap_aligned_alloc(std::size_t alignment, std::size_t size) {
  void* pointer = __real_aligned_alloc(alignment, size);
  account_alloc(pointer);
  return pointer;
}

}  // extern "C"
