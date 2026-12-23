#ifndef PQFW_HAL_ACCELERATOR_HPP
#define PQFW_HAL_ACCELERATOR_HPP

// Accelerator HAL: descriptor/completion ABI codecs, SPSC rings with
// doorbells, interrupt delivery, and the accelerator contract.
//
// This header is self-contained (hal/ may only include core/). The MMIO
// register offsets are passed in by the caller, which takes them from the
// generated pqforge_hal header through abi/ - no offset is retyped here.
//
// Two accelerator bindings exist:
//   - CsrStubAccelerator drives the real CSR stub through the rings and
//     doorbells. The stub has no datapath, so an execution request returns a
//     typed "no datapath" error. It never fabricates an output.
//   - SoftwareAccelerator executes through IKernelAccelerator. The PQCore
//     software Keccak accelerator implements the permutation; without the
//     PQCore bridge linked, the kernel fails closed.

#include <array>

#include "pqfw/core/result.hpp"
#include "pqfw/core/span.hpp"
#include "pqfw/core/types.hpp"
#include "pqfw/hal/i_mmio.hpp"

namespace pqfw {
namespace hal {

// --- Descriptor ABI 1 -------------------------------------------------------

enum class AccelOpcode : u16 {
  kNttMlKem = 1,
  kInttMlKem = 2,
  kNttMlDsa = 3,
  kInttMlDsa = 4,
  kSha3_256 = 16,
  kShake128 = 17,
  kShake256 = 18,
};

inline constexpr u16 kDescriptorFlagLast = 1U << 0U;
inline constexpr u16 kDescriptorFlagIrq = 1U << 1U;
inline constexpr u16 kDescriptorFlagKnown = kDescriptorFlagLast | kDescriptorFlagIrq;

inline constexpr usize kDescriptorWords = 8U;
inline constexpr usize kCompletionWords = 4U;

// Wire layout: sequence, opcode/flags, input_len, output_len, input_addr,
// output_addr, key_handle, reserved.
struct Descriptor {
  u32 sequence;
  u16 opcode;
  u16 flags;
  u32 input_len;
  u32 output_len;
  u32 input_addr;
  u32 output_addr;
  u32 key_handle;
  u32 reserved;
};

struct Completion {
  u32 sequence;
  i32 status;
  u32 output_len;
  u32 reserved;
};

[[nodiscard]] bool is_known_opcode(u16 opcode) noexcept;

void encode_descriptor(const Descriptor& descriptor,
                       std::array<u32, kDescriptorWords>& words) noexcept;
[[nodiscard]] Result<Descriptor> decode_descriptor(
    const std::array<u32, kDescriptorWords>& words) noexcept;
void encode_completion(const Completion& completion,
                       std::array<u32, kCompletionWords>& words) noexcept;
[[nodiscard]] Result<Completion> decode_completion(
    const std::array<u32, kCompletionWords>& words) noexcept;

// Both ranges must be word aligned, inside the shared I/O window, and the
// descriptor's reserved word and flag bits must be zero/known.
[[nodiscard]] Result<void> validate_descriptor(const Descriptor& descriptor,
                                               u32 shared_io_bytes) noexcept;
[[nodiscard]] Result<void> validate_completion(const Completion& completion,
                                               u32 shared_io_bytes) noexcept;

// --- Doorbells and rings ----------------------------------------------------

class IDoorbell {
 public:
  IDoorbell() = default;
  IDoorbell(const IDoorbell&) = delete;
  IDoorbell& operator=(const IDoorbell&) = delete;
  IDoorbell(IDoorbell&&) = delete;
  IDoorbell& operator=(IDoorbell&&) = delete;

  [[nodiscard]] virtual Result<u32> read() const noexcept = 0;
  [[nodiscard]] virtual Result<void> write(u32 value) noexcept = 0;

 protected:
  ~IDoorbell() = default;
};

class MmioDoorbell final : public IDoorbell {
 public:
  MmioDoorbell(IMmio& mmio, u32 offset) noexcept : mmio_(mmio), offset_(offset) {}
  MmioDoorbell(const MmioDoorbell&) = delete;
  MmioDoorbell& operator=(const MmioDoorbell&) = delete;
  MmioDoorbell(MmioDoorbell&&) = delete;
  MmioDoorbell& operator=(MmioDoorbell&&) = delete;
  ~MmioDoorbell() = default;

  [[nodiscard]] Result<u32> read() const noexcept override { return mmio_.read32(offset_); }
  [[nodiscard]] Result<void> write(u32 value) noexcept override {
    return mmio_.write32(offset_, value);
  }
  [[nodiscard]] u32 offset() const noexcept { return offset_; }

 private:
  IMmio& mmio_;
  u32 offset_;
};

// Interrupt delivery: IRQ is W1C, IRQ_ENABLE masks it, and the sink sees only
// enabled pending bits. The pending bits are acknowledged after the sink runs.
class IIrqSink {
 public:
  IIrqSink() = default;
  IIrqSink(const IIrqSink&) = delete;
  IIrqSink& operator=(const IIrqSink&) = delete;
  IIrqSink(IIrqSink&&) = delete;
  IIrqSink& operator=(IIrqSink&&) = delete;

  virtual void on_interrupt(u32 bits) noexcept = 0;

 protected:
  ~IIrqSink() = default;
};

class IrqDelivery final {
 public:
  IrqDelivery(IMmio& mmio, u32 irq_offset, u32 irq_enable_offset) noexcept
      : mmio_(mmio), irq_offset_(irq_offset), irq_enable_offset_(irq_enable_offset) {}

  // Returns the delivered bit mask (0 when nothing is pending or enabled).
  [[nodiscard]] Result<u32> service(IIrqSink& sink) noexcept;

 private:
  IMmio& mmio_;
  u32 irq_offset_;
  u32 irq_enable_offset_;
};

// Fixed-capacity SPSC ring whose slots live in the MMIO window and whose
// head/tail are doorbell registers. A CRC-32C side-band in firmware RAM
// protects each slot because ABI 1 has no CRC word in the slot.
class DescriptorRing final {
 public:
  static constexpr usize kMaxEntries = 64U;

  DescriptorRing(IMmio& mmio, u32 ring_offset, IDoorbell& head,
                 IDoorbell& tail, u32 entries) noexcept;

  DescriptorRing(const DescriptorRing&) = delete;
  DescriptorRing& operator=(const DescriptorRing&) = delete;
  DescriptorRing(DescriptorRing&&) = delete;
  DescriptorRing& operator=(DescriptorRing&&) = delete;
  ~DescriptorRing() = default;

  // Producer (host): writes the slot then publishes the new head.
  [[nodiscard]] Result<void> push(const Descriptor& descriptor) noexcept;
  // Consumer (device): reads the slot, rejects a corrupt one without
  // consuming it, then publishes the new tail.
  [[nodiscard]] Result<Descriptor> pop() noexcept;
  // Drops a corrupt slot so the ring cannot wedge.
  [[nodiscard]] Result<void> discard_head() noexcept;

  [[nodiscard]] u32 used() const noexcept;
  [[nodiscard]] u32 capacity() const noexcept { return entries_ - 1U; }
  [[nodiscard]] u32 corrupt_slots() const noexcept { return corrupt_; }

 private:
  [[nodiscard]] Result<u32> slot_offset(u32 index) const noexcept;
  [[nodiscard]] static u32 next(u32 index, u32 entries) noexcept;

  IMmio& mmio_;
  u32 ring_offset_;
  IDoorbell& head_;
  IDoorbell& tail_;
  u32 entries_;
  u32 last_pushed_;
  u32 last_popped_;
  u32 corrupt_;
  std::array<u32, kMaxEntries> crc_;
};

class CompletionRing final {
 public:
  static constexpr usize kMaxEntries = 64U;

  CompletionRing(IMmio& mmio, u32 ring_offset, IDoorbell& head,
                 IDoorbell& tail, u32 entries) noexcept;

  CompletionRing(const CompletionRing&) = delete;
  CompletionRing& operator=(const CompletionRing&) = delete;
  CompletionRing(CompletionRing&&) = delete;
  CompletionRing& operator=(CompletionRing&&) = delete;
  ~CompletionRing() = default;

  // Producer (device): writes the completion then publishes the new head.
  [[nodiscard]] Result<void> push(const Completion& completion) noexcept;
  // Consumer (host): reads and validates the slot, then publishes the tail.
  [[nodiscard]] Result<Completion> pop() noexcept;
  [[nodiscard]] Result<void> discard_head() noexcept;

  [[nodiscard]] u32 used() const noexcept;
  [[nodiscard]] u32 capacity() const noexcept { return entries_ - 1U; }

 private:
  [[nodiscard]] Result<u32> slot_offset(u32 index) const noexcept;
  [[nodiscard]] static u32 next(u32 index, u32 entries) noexcept;

  IMmio& mmio_;
  u32 ring_offset_;
  IDoorbell& head_;
  IDoorbell& tail_;
  u32 entries_;
  u32 last_pushed_;
  u32 last_popped_;
  std::array<u32, kMaxEntries> crc_;
};

// --- Accelerator contract ---------------------------------------------------

enum class AcceleratorStatus : u8 { kReady = 0, kBusy = 1, kFaulted = 2, kOffline = 3 };

// Keccak sponge parameters: rate in bytes and the domain-separation byte
// (0x06 for SHA3, 0x1F for SHAKE).
struct KeccakSpongeParams {
  u32 rate_bytes;
  u8 domain;
};

struct AcceleratorCapabilities {
  u16 abi_version;
  u16 family_mask;
  u32 max_input_bytes;
  u32 max_output_bytes;
  u16 ring_depth;
};

class IAccelerator {
 public:
  IAccelerator() = default;
  IAccelerator(const IAccelerator&) = delete;
  IAccelerator& operator=(const IAccelerator&) = delete;
  IAccelerator(IAccelerator&&) = delete;
  IAccelerator& operator=(IAccelerator&&) = delete;

  [[nodiscard]] virtual AcceleratorCapabilities capabilities() const noexcept = 0;
  [[nodiscard]] virtual AcceleratorStatus status() const noexcept = 0;
  // Executes one descriptor. On failure the completion carries the typed
  // status and no output length; a caller must never use shared-I/O output
  // after an error.
  [[nodiscard]] virtual Result<void> submit(const Descriptor& descriptor,
                                           Completion& completion) noexcept = 0;
  [[nodiscard]] virtual Result<void> zeroize() noexcept = 0;

 protected:
  ~IAccelerator() = default;
};

// Binds the descriptor engine to a datapath. A kernel that cannot execute an
// operation returns kUnsupported; it never returns an approximate answer.
class IKernelAccelerator {
 public:
  IKernelAccelerator() = default;
  IKernelAccelerator(const IKernelAccelerator&) = delete;
  IKernelAccelerator& operator=(const IKernelAccelerator&) = delete;
  IKernelAccelerator(IKernelAccelerator&&) = delete;
  IKernelAccelerator& operator=(IKernelAccelerator&&) = delete;

  // One Keccak-f[1600] permutation per state; `states` holds state_count*25
  // 64-bit words. Mirrors PQCore's KeccakAccelerator trait.
  [[nodiscard]] virtual Result<void> keccak_permute(u64* states,
                                                    u32 state_count) noexcept = 0;

  // Keccak sponge over the permutation: absorbs `in`, squeezes `out_len`
  // bytes. The default is the software sponge built on keccak_permute, so a
  // backend with a real sponge datapath can override it while the firmware
  // keeps calling this one interface. A backend without a permutation (the
  // CSR stub) propagates its typed kUnsupported.
  [[nodiscard]] virtual Result<void> keccak_sponge(
      const KeccakSpongeParams& params, const u8* in, usize in_len, u8* out,
      usize out_len) noexcept;

  // ML-KEM NTT/INTT over one 256-coefficient polynomial modulo q = 3329.
  // `values` holds 256 coefficients in [0, q). The default has no datapath.
  [[nodiscard]] virtual Result<void> ntt_mlkem(u16* values, u32 count,
                                               bool inverse) noexcept {
    static_cast<void>(values);
    static_cast<void>(count);
    static_cast<void>(inverse);
    return Error::kUnsupported;
  }

  // ML-DSA NTT/INTT over one 256-coefficient polynomial modulo q = 8380417.
  // `values` holds 256 signed coefficients. The default has no datapath.
  [[nodiscard]] virtual Result<void> ntt_mldsa(i32* values, u32 count,
                                               bool inverse) noexcept {
    static_cast<void>(values);
    static_cast<void>(count);
    static_cast<void>(inverse);
    return Error::kUnsupported;
  }

  // True only when a real datapath is bound.
  [[nodiscard]] virtual bool available() const noexcept = 0;

 protected:
  ~IKernelAccelerator() = default;
};

// Portable software datapath: the Keccak-f[1600] permutation, the sponge over
// it and the ML-KEM/ML-DSA NTT. It needs no external library, so the firmware
// has one kernel interface whether the backend is this, PQCore's software
// accelerator or the CSR stub.
class SoftwareKernel final : public IKernelAccelerator {
 public:
  SoftwareKernel() noexcept = default;
  ~SoftwareKernel() = default;

  [[nodiscard]] Result<void> keccak_permute(u64* states,
                                            u32 state_count) noexcept override;
  [[nodiscard]] Result<void> ntt_mlkem(u16* values, u32 count,
                                       bool inverse) noexcept override;
  [[nodiscard]] Result<void> ntt_mldsa(i32* values, u32 count,
                                       bool inverse) noexcept override;
  [[nodiscard]] bool available() const noexcept override { return true; }
};

// PQCore's SoftwareKeccakAccelerator, reached through a bridge C ABI. When the
// bridge is not linked, every operation fails closed.
class PqcoreSoftwareKernel final : public IKernelAccelerator {
 public:
  PqcoreSoftwareKernel() noexcept = default;
  ~PqcoreSoftwareKernel() = default;

  [[nodiscard]] static constexpr bool linked() noexcept {
#if defined(PQFW_HAVE_PQCORE_ACCEL)
    return true;
#else
    return false;
#endif
  }

  [[nodiscard]] Result<void> keccak_permute(u64* states,
                                            u32 state_count) noexcept override;
  [[nodiscard]] bool available() const noexcept override { return linked(); }
};

// The CSR stub has registers only: it validates and rings doorbells, then
// reports a typed no-datapath error.
class CsrStubKernel final : public IKernelAccelerator {
 public:
  CsrStubKernel() noexcept = default;
  ~CsrStubKernel() = default;

  [[nodiscard]] Result<void> keccak_permute(u64* /*states*/,
                                            u32 /*state_count*/) noexcept override {
    return Error::kUnsupported;
  }
  [[nodiscard]] bool available() const noexcept override { return false; }
};

// Descriptor engine over a kernel. The sponge and NTT opcodes execute through
// the kernel interface when a shared-I/O binding is present; without one (or
// without a datapath) the completion is a typed failure, never a fake answer.
class SoftwareAccelerator final : public IAccelerator {
 public:
  explicit SoftwareAccelerator(IKernelAccelerator& kernel) noexcept
      : kernel_(kernel), mmio_(nullptr), shared_base_(0U), faulted_(false) {}

  // Executes descriptor input/output through the shared-I/O window.
  SoftwareAccelerator(IKernelAccelerator& kernel, IMmio& mmio,
                      u32 shared_base) noexcept
      : kernel_(kernel), mmio_(&mmio), shared_base_(shared_base),
        faulted_(false) {}

  [[nodiscard]] AcceleratorCapabilities capabilities() const noexcept override;
  [[nodiscard]] AcceleratorStatus status() const noexcept override {
    return faulted_ ? AcceleratorStatus::kFaulted : AcceleratorStatus::kReady;
  }
  [[nodiscard]] Result<void> submit(const Descriptor& descriptor,
                                   Completion& completion) noexcept override;
  [[nodiscard]] Result<void> zeroize() noexcept override {
    faulted_ = false;
    return {};
  }

 private:
  [[nodiscard]] Result<void> run_sponge(const Descriptor& descriptor,
                                       const KeccakSpongeParams& params,
                                       u32 output_bytes,
                                       Completion& completion) noexcept;
  [[nodiscard]] Result<void> run_ntt(const Descriptor& descriptor,
                                    bool mldsa, bool inverse,
                                    Completion& completion) noexcept;

  IKernelAccelerator& kernel_;
  IMmio* mmio_;
  u32 shared_base_;
  bool faulted_;
};

// CSR-stub accelerator: descriptors go through the H2D ring and the head
// doorbell, and completions come back through the D2H ring. Execution has no
// datapath, so the completion carries kUnsupported and the shared-I/O output
// is never claimed as valid.
class CsrStubAccelerator final : public IAccelerator {
 public:
  CsrStubAccelerator(DescriptorRing& h2d, CompletionRing& d2h,
                     IMmio& mmio, u32 status_offset) noexcept;

  [[nodiscard]] AcceleratorCapabilities capabilities() const noexcept override;
  [[nodiscard]] AcceleratorStatus status() const noexcept override;
  [[nodiscard]] Result<void> submit(const Descriptor& descriptor,
                                   Completion& completion) noexcept override;
  [[nodiscard]] Result<void> zeroize() noexcept override;

  [[nodiscard]] u32 doorbell_writes() const noexcept { return doorbell_writes_; }

 private:
  DescriptorRing& h2d_;
  CompletionRing& d2h_;
  IMmio& mmio_;
  u32 status_offset_;
  u32 doorbell_writes_;
};

// Bounded copy out of the shared I/O window. `length` comes from the device
// and is validated against both the destination span and the window size.
[[nodiscard]] Result<void> copy_from_shared(IMmio& mmio, u32 shared_base,
                                           u32 offset, ByteSpan out) noexcept;
[[nodiscard]] Result<void> copy_to_shared(IMmio& mmio, u32 shared_base,
                                         u32 offset, ConstByteSpan in) noexcept;

}  // namespace hal
}  // namespace pqfw

#endif  // PQFW_HAL_ACCELERATOR_HPP
