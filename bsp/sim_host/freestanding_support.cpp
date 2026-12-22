// Minimal freestanding support routines.
//
// GCC may emit calls to memcpy/memset/memmove/memcmp even with -ffreestanding
// (for aggregate copies and initialization). The firmware image links with
// -nostdlib, so it provides exactly those four symbols itself. This file is
// compiled only for the freestanding image (PQFW_FREESTANDING_IMAGE), never
// into the host unit-test binary.

#if defined(PQFW_FREESTANDING_IMAGE)

#include <cstddef>

extern "C" void* memset(void* destination, int value, std::size_t count) {
  unsigned char* bytes = static_cast<unsigned char*>(destination);
  for (std::size_t index = 0U; index < count; ++index) {
    bytes[index] = static_cast<unsigned char>(value);
  }
  return destination;
}

extern "C" void* memcpy(void* destination, const void* source,
                       std::size_t count) {
  unsigned char* to = static_cast<unsigned char*>(destination);
  const unsigned char* from = static_cast<const unsigned char*>(source);
  for (std::size_t index = 0U; index < count; ++index) {
    to[index] = from[index];
  }
  return destination;
}

extern "C" void* memmove(void* destination, const void* source,
                        std::size_t count) {
  unsigned char* to = static_cast<unsigned char*>(destination);
  const unsigned char* from = static_cast<const unsigned char*>(source);
  if (to < from) {
    for (std::size_t index = 0U; index < count; ++index) {
      to[index] = from[index];
    }
  } else if (to > from) {
    for (std::size_t index = count; index > 0U; --index) {
      to[index - 1U] = from[index - 1U];
    }
  }
  return destination;
}

extern "C" int memcmp(const void* left, const void* right, std::size_t count) {
  const unsigned char* a = static_cast<const unsigned char*>(left);
  const unsigned char* b = static_cast<const unsigned char*>(right);
  for (std::size_t index = 0U; index < count; ++index) {
    if (a[index] != b[index]) {
      return (a[index] < b[index]) ? -1 : 1;
    }
  }
  return 0;
}

#endif  // PQFW_FREESTANDING_IMAGE
