#ifndef PQFW_CORE_SPAN_HPP
#define PQFW_CORE_SPAN_HPP

// Bounded non-owning view.
//
// Every access is checked against the recorded length: indexing traps on a
// violated invariant and sub-views return Result instead of wrapping. The
// class performs no allocation and no ownership transfer.

#include <cstddef>
#include <type_traits>

#include "pqfw/core/result.hpp"
#include "pqfw/core/types.hpp"

namespace pqfw {

template <typename T>
class Span {
 public:
  constexpr Span() noexcept : data_(nullptr), size_(0U) {}
  constexpr Span(T* data, usize size) noexcept : data_(data), size_(size) {}

  template <usize N>
  constexpr Span(T (&array)[N]) noexcept : data_(array), size_(N) {}

  // Qualification conversion, e.g. Span<u8> -> Span<const u8>.
  template <typename U, typename = std::enable_if_t<std::is_convertible<U*, T*>::value>>
  constexpr Span(Span<U> other) noexcept : data_(other.data()), size_(other.size()) {}

  constexpr T* data() const noexcept { return data_; }
  constexpr usize size() const noexcept { return size_; }
  constexpr bool empty() const noexcept { return size_ == 0U; }

  // Bounds violations are programming errors and trap.
  constexpr T& operator[](usize index) const noexcept {
    if (index >= size_) {
      trap();
    }
    return data_[index];
  }

  constexpr bool try_get(usize index, T& out) const noexcept {
    if (index >= size_) {
      return false;
    }
    out = data_[index];
    return true;
  }

  constexpr Result<Span> subspan(usize offset, usize count) const noexcept {
    if (offset > size_ || count > (size_ - offset)) {
      return Error::kOutOfRange;
    }
    // Bounded pointer arithmetic: offset <= size_, so the result stays in
    // the object the span describes (or one-past-the-end when count is 0).
    return Span(data_ + offset, count);
  }

  constexpr Result<Span> first(usize count) const noexcept { return subspan(0U, count); }

  constexpr Result<Span> last(usize count) const noexcept {
    if (count > size_) {
      return Error::kOutOfRange;
    }
    return subspan(size_ - count, count);
  }

 private:
  T* data_;
  usize size_;
};

using ByteSpan = Span<u8>;
using ConstByteSpan = Span<const u8>;

// Big-endian field readers over a checked span. They return Result instead of
// assuming the caller validated the length.
inline Result<u16> read_be16(ConstByteSpan bytes, usize offset) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 2U) {
    return Error::kInvalidLength;
  }
  return pqfw::read_be16(bytes.data() + offset);
}

inline Result<u32> read_be32(ConstByteSpan bytes, usize offset) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 4U) {
    return Error::kInvalidLength;
  }
  return pqfw::read_be32(bytes.data() + offset);
}

inline Result<u16> read_le16(ConstByteSpan bytes, usize offset) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 2U) {
    return Error::kInvalidLength;
  }
  return pqfw::read_le16(bytes.data() + offset);
}

inline Result<u32> read_le32(ConstByteSpan bytes, usize offset) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 4U) {
    return Error::kInvalidLength;
  }
  return pqfw::read_le32(bytes.data() + offset);
}

inline Result<void> write_be16(ByteSpan bytes, usize offset, u16 value) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 2U) {
    return Error::kInvalidLength;
  }
  pqfw::write_be16(bytes.data() + offset, value);
  return {};
}

inline Result<void> write_be32(ByteSpan bytes, usize offset, u32 value) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 4U) {
    return Error::kInvalidLength;
  }
  pqfw::write_be32(bytes.data() + offset, value);
  return {};
}

inline Result<void> write_le32(ByteSpan bytes, usize offset, u32 value) noexcept {
  if (offset > bytes.size() || (bytes.size() - offset) < 4U) {
    return Error::kInvalidLength;
  }
  pqfw::write_le32(bytes.data() + offset, value);
  return {};
}

}  // namespace pqfw

#endif  // PQFW_CORE_SPAN_HPP
