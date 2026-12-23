// Generated register header. Do not edit by hand.
//
// Source: register_schema.toml; regenerate with
// scripts/generate-register-schema.sh and verify with
// scripts/check-register-schema.sh.
//
// Constant naming: SCREAMING_SNAKE Rust names become kPascalCase.

#ifndef PQFORGE_HAL_REGS_HPP
#define PQFORGE_HAL_REGS_HPP

#include <cstddef>
#include <cstdint>

namespace pqforge {
namespace regs {

// Types

// One 32-byte ABI descriptor slot.
struct DescriptorSlot {
    // Word 0: `sequence`.
    std::uint32_t sequence;
    // Word 1: `opcode_flags`.
    std::uint32_t opcode_flags;
    // Word 2: `input_len`.
    std::uint32_t input_len;
    // Word 3: `output_len`.
    std::uint32_t output_len;
    // Word 4: `input_addr`.
    std::uint32_t input_addr;
    // Word 5: `output_addr`.
    std::uint32_t output_addr;
    // Word 6: `key_handle`.
    std::uint32_t key_handle;
    // Word 7: `reserved`.
    std::uint32_t reserved;
};
static_assert(sizeof(DescriptorSlot) == 32, "DescriptorSlot size drift");

// One 16-byte ABI completion slot.
struct CompletionSlot {
    // Word 0: `sequence`.
    std::uint32_t sequence;
    // Word 1: `status`.
    std::uint32_t status;
    // Word 2: `output_len`.
    std::uint32_t output_len;
    // Word 3: `reserved`.
    std::uint32_t reserved;
};
static_assert(sizeof(CompletionSlot) == 16, "CompletionSlot size drift");

// One 16-byte microcode instruction.
struct Instruction {
    // Word 0: `opcode`.
    std::uint32_t opcode;
    // Word 1: `operand_a`.
    std::uint32_t operand_a;
    // Word 2: `operand_b`.
    std::uint32_t operand_b;
    // Word 3: `flags`.
    std::uint32_t flags;
};
static_assert(sizeof(Instruction) == 16, "Instruction size drift");

// Window geometry

inline constexpr std::uint32_t kAcceleratorBase = 0x3000'0000u;
inline constexpr std::uint32_t kAcceleratorWindowBytes = 0x0001'0000u;
// Control, status, interrupt, and command registers, then the host-to-device descriptor ring.
inline constexpr std::uint32_t kCsrWindowOffset = 0x0000'0000u;
inline constexpr std::uint32_t kCsrWindowBytes = 0x0000'1000u;
// Host/device mailbox registers, payload RAM, and the device-to-host completion ring.
inline constexpr std::uint32_t kMailboxWindowOffset = 0x0000'1000u;
inline constexpr std::uint32_t kMailboxWindowBytes = 0x0000'1000u;
// Accelerator microcode RAM.
inline constexpr std::uint32_t kInstructionWindowOffset = 0x0000'2000u;
inline constexpr std::uint32_t kInstructionWindowBytes = 0x0000'4000u;
// Host-visible input/output data. No secrets may be stored here.
inline constexpr std::uint32_t kSharedIoWindowOffset = 0x0000'6000u;
inline constexpr std::uint32_t kSharedIoWindowBytes = 0x0000'8000u;
// Write-only key material, slot index, commit strobe, and hardware zeroize.
inline constexpr std::uint32_t kKeyVaultWindowOffset = 0x0000'E000u;
inline constexpr std::uint32_t kKeyVaultWindowBytes = 0x0000'1000u;
// Bring-up registers and the one-way OTP/eFuse array.
inline constexpr std::uint32_t kReservedWindowOffset = 0x0000'F000u;
inline constexpr std::uint32_t kReservedWindowBytes = 0x0000'1000u;

// Registers and bit positions

// Access policy of one register as seen from the bus master.
enum class Access : std::uint8_t {
    ReadWrite,
    ReadOnly,
    WriteOnly,
    WriteOneToClear,
};
// Control register.
inline constexpr std::uint32_t kCsrCtrl = 0x0000'0000u;
inline constexpr Access kCsrCtrlAccess = Access::ReadWrite;
inline constexpr std::uint32_t kCtrlStart = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kCtrlReset = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kCtrlIrqEnable = std::uint32_t{1} << 2;
inline constexpr std::uint32_t kCtrlZeroize = std::uint32_t{1} << 3;
// Read-only hardware status register.
inline constexpr std::uint32_t kCsrStatus = 0x0000'0004u;
inline constexpr Access kCsrStatusAccess = Access::ReadOnly;
inline constexpr std::uint32_t kStatusReady = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kStatusBusy = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kStatusDone = std::uint32_t{1} << 2;
inline constexpr std::uint32_t kStatusFault = std::uint32_t{1} << 3;
inline constexpr std::uint32_t kStatusKeyVaultLocked = std::uint32_t{1} << 4;
// Interrupt-pending register (write one to clear).
inline constexpr std::uint32_t kCsrIrq = 0x0000'0008u;
inline constexpr Access kCsrIrqAccess = Access::ReadWrite;
inline constexpr std::uint32_t kIrqDone = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kIrqFault = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kIrqMailbox = std::uint32_t{1} << 2;
// Interrupt-enable register; uses the same bits as CSR_IRQ.
inline constexpr std::uint32_t kCsrIrqEnable = 0x0000'000Cu;
inline constexpr Access kCsrIrqEnableAccess = Access::ReadWrite;
// Command register.
inline constexpr std::uint32_t kCsrCommand = 0x0000'0010u;
inline constexpr Access kCsrCommandAccess = Access::ReadWrite;
// Last error code.
inline constexpr std::uint32_t kCsrError = 0x0000'0014u;
inline constexpr Access kCsrErrorAccess = Access::ReadWrite;
// Command sequence number.
inline constexpr std::uint32_t kCsrSequence = 0x0000'0018u;
inline constexpr Access kCsrSequenceAccess = Access::ReadWrite;
// Host-to-device descriptor ring base address.
inline constexpr std::uint32_t kCsrDescriptorAddr = 0x0000'001Cu;
inline constexpr Access kCsrDescriptorAddrAccess = Access::ReadWrite;
// Device-to-host completion ring base address.
inline constexpr std::uint32_t kCsrCompletionAddr = 0x0000'0020u;
inline constexpr Access kCsrCompletionAddrAccess = Access::ReadWrite;
// Read-only version register: hardware ID in the upper half, ABI in the lower.
inline constexpr std::uint32_t kCsrVersion = 0x0000'00FCu;
inline constexpr Access kCsrVersionAccess = Access::ReadOnly;
// Tamper source latch. Hardware sets bits; software clears a bit by writing one to it.
inline constexpr std::uint32_t kTamperStatus = 0x0000'0024u;
inline constexpr Access kTamperStatusAccess = Access::WriteOneToClear;
inline constexpr std::uint32_t kTamperMesh = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kTamperVoltage = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kTamperClock = std::uint32_t{1} << 2;
inline constexpr std::uint32_t kTamperTemperature = std::uint32_t{1} << 3;
inline constexpr std::uint32_t kTamperDebug = std::uint32_t{1} << 4;
inline constexpr std::uint32_t kTamperSoftware = std::uint32_t{1} << 5;
// Write-only zeroize trigger. Writing ZEROIZE_TRIGGER_MAGIC starts an immediate hardware zeroize; any other value is ignored.
inline constexpr std::uint32_t kZeroizeTrigger = 0x0000'0028u;
inline constexpr Access kZeroizeTriggerAccess = Access::WriteOnly;
// Write-only windowed watchdog kick. Alternate WATCHDOG_KICK_SEQ0 and WATCHDOG_KICK_SEQ1 between WATCHDOG_MIN_TICKS and WATCHDOG_TIMEOUT_TICKS.
inline constexpr std::uint32_t kWatchdogKick = 0x0000'002Cu;
inline constexpr Access kWatchdogKickAccess = Access::WriteOnly;
// Non-production fault-injection latch for bring-up tests. Writes are refused when the production lock is set; even unlocked builds require FAULT_INJECT_UNLOCK_MAGIC first.
inline constexpr std::uint32_t kFaultInjectDiag = 0x0000'0030u;
inline constexpr Access kFaultInjectDiagAccess = Access::ReadWrite;
inline constexpr bool kFaultInjectDiagProductionAllowed = false;
inline constexpr std::uint32_t kFaultInjectTamper = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kFaultInjectClock = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kFaultInjectVoltage = std::uint32_t{1} << 2;
inline constexpr std::uint32_t kFaultInjectState = std::uint32_t{1} << 3;
inline constexpr std::uint32_t kFaultInjectZeroize = std::uint32_t{1} << 4;
// Host-to-device ring head doorbell. The host publishes descriptors and then writes the head; the device reads it.
inline constexpr std::uint32_t kH2dHeadDoorbell = 0x0000'0034u;
inline constexpr Access kH2dHeadDoorbellAccess = Access::ReadWrite;
// Host-to-device ring tail doorbell. The device writes the tail after consuming descriptors; the host reads it.
inline constexpr std::uint32_t kH2dTailDoorbell = 0x0000'0038u;
inline constexpr Access kH2dTailDoorbellAccess = Access::ReadWrite;
// Host-to-device command FIFO.
inline constexpr std::uint32_t kMailboxCommand = 0x0000'0000u;
inline constexpr Access kMailboxCommandAccess = Access::ReadWrite;
// Device-to-host response FIFO.
inline constexpr std::uint32_t kMailboxResponse = 0x0000'0004u;
inline constexpr Access kMailboxResponseAccess = Access::ReadWrite;
// Read-only mailbox FIFO status.
inline constexpr std::uint32_t kMailboxStatus = 0x0000'0008u;
inline constexpr Access kMailboxStatusAccess = Access::ReadOnly;
inline constexpr std::uint32_t kMailboxStatusEmpty = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kMailboxStatusFull = std::uint32_t{1} << 1;
// Mailbox FIFO depth.
inline constexpr std::uint32_t kMailboxDepth = 0x0000'000Cu;
inline constexpr Access kMailboxDepthAccess = Access::ReadWrite;
// Device-to-host ring head doorbell. The device publishes completions and then writes the head; the host reads it.
inline constexpr std::uint32_t kD2hHeadDoorbell = 0x0000'0C00u;
inline constexpr Access kD2hHeadDoorbellAccess = Access::ReadWrite;
// Device-to-host ring tail doorbell. The host writes the tail after consuming completions; the device reads it.
inline constexpr std::uint32_t kD2hTailDoorbell = 0x0000'0C04u;
inline constexpr Access kD2hTailDoorbellAccess = Access::ReadWrite;
// Shared input/output data register.
inline constexpr std::uint32_t kSharedIoData = 0x0000'0000u;
inline constexpr Access kSharedIoDataAccess = Access::ReadWrite;
// Shared I/O transfer length.
inline constexpr std::uint32_t kSharedIoLength = 0x0000'0004u;
inline constexpr Access kSharedIoLengthAccess = Access::ReadWrite;
// Shared I/O status.
inline constexpr std::uint32_t kSharedIoStatus = 0x0000'0008u;
inline constexpr Access kSharedIoStatusAccess = Access::ReadWrite;
// Shared I/O capacity in bytes.
inline constexpr std::uint32_t kSharedIoCapacity = 0x0000'000Cu;
inline constexpr Access kSharedIoCapacityAccess = Access::ReadWrite;
// Write-only key material register. A read never returns staged key bytes.
inline constexpr std::uint32_t kKeyVaultData = 0x0000'0000u;
inline constexpr Access kKeyVaultDataAccess = Access::WriteOnly;
// Key slot index.
inline constexpr std::uint32_t kKeyVaultIndex = 0x0000'0004u;
inline constexpr Access kKeyVaultIndexAccess = Access::ReadWrite;
// Commit the staged key.
inline constexpr std::uint32_t kKeyVaultCommit = 0x0000'0008u;
inline constexpr Access kKeyVaultCommitAccess = Access::ReadWrite;
// Key vault status.
inline constexpr std::uint32_t kKeyVaultStatus = 0x0000'000Cu;
inline constexpr Access kKeyVaultStatusAccess = Access::ReadWrite;
inline constexpr std::uint32_t kKeyVaultStatusReady = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kKeyVaultStatusCommitted = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kKeyVaultStatusZeroized = std::uint32_t{1} << 2;
// Hardware zeroize strobe.
inline constexpr std::uint32_t kKeyVaultZeroize = 0x0000'0010u;
inline constexpr Access kKeyVaultZeroizeAccess = Access::ReadWrite;
// Scratch register used by bring-up tests.
inline constexpr std::uint32_t kReservedScratch = 0x0000'0000u;
inline constexpr Access kReservedScratchAccess = Access::ReadWrite;
// Read-only window magic value.
inline constexpr std::uint32_t kReservedMagic = 0x0000'0004u;
inline constexpr Access kReservedMagicAccess = Access::ReadOnly;
// Secure-element status. PRESENT and READY are hardware state; ROLLBACK_LATCHED is sticky until reset.
inline constexpr std::uint32_t kSeStatus = 0x0000'0008u;
inline constexpr Access kSeStatusAccess = Access::ReadOnly;
inline constexpr std::uint32_t kSeStatusPresent = std::uint32_t{1} << 0;
inline constexpr std::uint32_t kSeStatusReady = std::uint32_t{1} << 1;
inline constexpr std::uint32_t kSeStatusRollbackLatched = std::uint32_t{1} << 2;
// Secure-element domain selector. Values at or above SE_DOMAIN_COUNT are rejected.
inline constexpr std::uint32_t kSeDomain = 0x0000'000Cu;
inline constexpr Access kSeDomainAccess = Access::ReadWrite;
// Monotonic counter value of the selected domain.
inline constexpr std::uint32_t kSeCounter = 0x0000'0010u;
inline constexpr Access kSeCounterAccess = Access::ReadOnly;
// Write-to-advance target for the selected domain. Counters never decrement.
inline constexpr std::uint32_t kSeCounterTarget = 0x0000'0014u;
inline constexpr Access kSeCounterTargetAccess = Access::WriteOnly;
// Write-to-burn OTP floor for the selected domain. Floors are one-way and never decrease.
inline constexpr std::uint32_t kSeOtpFloor = 0x0000'0018u;
inline constexpr Access kSeOtpFloorAccess = Access::WriteOnly;
// Current OTP floor of the selected domain.
inline constexpr std::uint32_t kSeOtpFloorValue = 0x0000'001Cu;
inline constexpr Access kSeOtpFloorValueAccess = Access::ReadOnly;
// Status code of the last secure-element operation; zero after success.
inline constexpr std::uint32_t kSeError = 0x0000'0020u;
inline constexpr Access kSeErrorAccess = Access::ReadOnly;

// ABI and policy constants

inline constexpr std::uint32_t kAbiVersion = 1u;
inline constexpr std::uint32_t kHardwareId = 0x0000'5046u;
inline constexpr std::uint32_t kDescriptorSlotWords = 8u;
inline constexpr std::uint32_t kDescriptorSlotBytes = 32u;
inline constexpr std::uint32_t kCompletionSlotWords = 4u;
inline constexpr std::uint32_t kCompletionSlotBytes = 16u;
inline constexpr std::uint32_t kInstructionWords = 4u;
inline constexpr std::uint32_t kInstructionBytes = 16u;
inline constexpr std::uint32_t kInstructionCount = 1024u;
inline constexpr std::uint32_t kInstructionRamBytes = kInstructionCount * kInstructionBytes;
// Value written to KEY_VAULT_ZEROIZE to request zeroization.
inline constexpr std::uint32_t kKeyVaultZeroizeStrobe = 0x0000'0001u;
// Magic value returned by RESERVED_MAGIC.
inline constexpr std::uint32_t kReservedMagicValue = 0x5046'0010u;
// Host-visible shared I/O capacity in bytes.
inline constexpr std::uint32_t kSharedIoBytes = kSharedIoWindowBytes;
// Mask of every implemented TAMPER_STATUS source bit.
inline constexpr std::uint32_t kTamperSourceMask = 0x0000'003Fu;
// Only value accepted by ZEROIZE_TRIGGER; any other write is ignored.
inline constexpr std::uint32_t kZeroizeTriggerMagic = 0xDEAD'55AAu;
// First value of the alternating windowed-watchdog kick sequence.
inline constexpr std::uint32_t kWatchdogKickSeq0 = 0x5A5A'A5A5u;
// Second value of the alternating windowed-watchdog kick sequence.
inline constexpr std::uint32_t kWatchdogKickSeq1 = 0xA5A5'5A5Au;
// Earliest tick at which a watchdog kick is accepted (closed-window bound).
inline constexpr std::uint32_t kWatchdogMinTicks = 0x0000'0010u;
// Ticks after the last accepted kick at which the watchdog expires.
inline constexpr std::uint32_t kWatchdogTimeoutTicks = 0x0000'0400u;
// Value written to FAULT_INJECT_DIAG to arm non-production fault injection; refused when the production lock is set.
inline constexpr std::uint32_t kFaultInjectUnlockMagic = 0x4649'554Cu;
// Number of secure-element counter domains; valid domain values are less than SE_DOMAIN_COUNT.
inline constexpr std::uint32_t kSeDomainCount = 0x0000'0005u;

// Rings, payload RAM, and one-way storage

// Host-to-device descriptor ring: 64 slots of the 32-byte ABI descriptor.
inline constexpr std::uint32_t kH2dRingOffset = 0x0000'0800u;
inline constexpr std::uint32_t kH2dRingAbsoluteOffset = kCsrWindowOffset + kH2dRingOffset;
inline constexpr std::uint32_t kH2dRingBytes = 0x0000'0800u;
inline constexpr std::uint32_t kH2dRingEntries = 64u;
inline constexpr std::uint32_t kH2dRingEntryBytes = 32u;
// Mailbox packet payload transaction window.
inline constexpr std::uint32_t kMailboxPayloadOffset = 0x0000'0100u;
inline constexpr std::uint32_t kMailboxPayloadAbsoluteOffset = kMailboxWindowOffset + kMailboxPayloadOffset;
inline constexpr std::uint32_t kMailboxPayloadBytes = 0x0000'0700u;
// Device-to-host completion ring: 64 slots of the 16-byte ABI completion.
inline constexpr std::uint32_t kD2hRingOffset = 0x0000'0800u;
inline constexpr std::uint32_t kD2hRingAbsoluteOffset = kMailboxWindowOffset + kD2hRingOffset;
inline constexpr std::uint32_t kD2hRingBytes = 0x0000'0400u;
inline constexpr std::uint32_t kD2hRingEntries = 64u;
inline constexpr std::uint32_t kD2hRingEntryBytes = 16u;
// One-way OTP/eFuse array for anti-rollback, debug lock, and provisioning state. Never inside the mailbox window.
inline constexpr std::uint32_t kOtpOffset = 0x0000'0800u;
inline constexpr std::uint32_t kOtpAbsoluteOffset = kReservedWindowOffset + kOtpOffset;
inline constexpr std::uint32_t kOtpBytes = 0x0000'0800u;

// Window blocks

// Control, status, interrupt, and command registers plus the host-to-device ring.
struct CsrBlock {
    std::uint32_t ctrl;
    std::uint32_t status;
    std::uint32_t irq;
    std::uint32_t irq_enable;
    std::uint32_t command;
    std::uint32_t error;
    std::uint32_t sequence;
    std::uint32_t descriptor_addr;
    std::uint32_t completion_addr;
    std::uint32_t tamper_status;
    std::uint32_t zeroize_trigger;
    std::uint32_t watchdog_kick;
    std::uint32_t fault_inject_diag;
    std::uint32_t h2d_head_doorbell;
    std::uint32_t h2d_tail_doorbell;
    std::uint8_t reserved_0[192];
    std::uint32_t version;
    std::uint8_t reserved_1[1792];
    DescriptorSlot h2d_ring[64];
};
static_assert(sizeof(CsrBlock) == kCsrWindowBytes, "CsrBlock size drift");
static_assert(offsetof(CsrBlock, ctrl) == kCsrCtrl, "CsrBlock.ctrl offset drift");
static_assert(offsetof(CsrBlock, status) == kCsrStatus, "CsrBlock.status offset drift");
static_assert(offsetof(CsrBlock, irq) == kCsrIrq, "CsrBlock.irq offset drift");
static_assert(offsetof(CsrBlock, irq_enable) == kCsrIrqEnable, "CsrBlock.irq_enable offset drift");
static_assert(offsetof(CsrBlock, command) == kCsrCommand, "CsrBlock.command offset drift");
static_assert(offsetof(CsrBlock, error) == kCsrError, "CsrBlock.error offset drift");
static_assert(offsetof(CsrBlock, sequence) == kCsrSequence, "CsrBlock.sequence offset drift");
static_assert(offsetof(CsrBlock, descriptor_addr) == kCsrDescriptorAddr, "CsrBlock.descriptor_addr offset drift");
static_assert(offsetof(CsrBlock, completion_addr) == kCsrCompletionAddr, "CsrBlock.completion_addr offset drift");
static_assert(offsetof(CsrBlock, tamper_status) == kTamperStatus, "CsrBlock.tamper_status offset drift");
static_assert(offsetof(CsrBlock, zeroize_trigger) == kZeroizeTrigger, "CsrBlock.zeroize_trigger offset drift");
static_assert(offsetof(CsrBlock, watchdog_kick) == kWatchdogKick, "CsrBlock.watchdog_kick offset drift");
static_assert(offsetof(CsrBlock, fault_inject_diag) == kFaultInjectDiag, "CsrBlock.fault_inject_diag offset drift");
static_assert(offsetof(CsrBlock, h2d_head_doorbell) == kH2dHeadDoorbell, "CsrBlock.h2d_head_doorbell offset drift");
static_assert(offsetof(CsrBlock, h2d_tail_doorbell) == kH2dTailDoorbell, "CsrBlock.h2d_tail_doorbell offset drift");
static_assert(offsetof(CsrBlock, version) == kCsrVersion, "CsrBlock.version offset drift");
static_assert(offsetof(CsrBlock, h2d_ring) == kH2dRingOffset, "CsrBlock.h2d_ring offset drift");

// Mailbox FIFO registers, payload RAM, and the device-to-host ring.
struct MailboxBlock {
    std::uint32_t command;
    std::uint32_t response;
    std::uint32_t status;
    std::uint32_t depth;
    std::uint8_t reserved_0[240];
    std::uint8_t payload[1792];
    CompletionSlot d2h_ring[64];
    std::uint32_t d2h_head_doorbell;
    std::uint32_t d2h_tail_doorbell;
    std::uint8_t reserved_1[1016];
};
static_assert(sizeof(MailboxBlock) == kMailboxWindowBytes, "MailboxBlock size drift");
static_assert(offsetof(MailboxBlock, command) == kMailboxCommand, "MailboxBlock.command offset drift");
static_assert(offsetof(MailboxBlock, response) == kMailboxResponse, "MailboxBlock.response offset drift");
static_assert(offsetof(MailboxBlock, status) == kMailboxStatus, "MailboxBlock.status offset drift");
static_assert(offsetof(MailboxBlock, depth) == kMailboxDepth, "MailboxBlock.depth offset drift");
static_assert(offsetof(MailboxBlock, payload) == kMailboxPayloadOffset, "MailboxBlock.payload offset drift");
static_assert(offsetof(MailboxBlock, d2h_ring) == kD2hRingOffset, "MailboxBlock.d2h_ring offset drift");
static_assert(offsetof(MailboxBlock, d2h_head_doorbell) == kD2hHeadDoorbell, "MailboxBlock.d2h_head_doorbell offset drift");
static_assert(offsetof(MailboxBlock, d2h_tail_doorbell) == kD2hTailDoorbell, "MailboxBlock.d2h_tail_doorbell offset drift");

// Microcode instruction RAM.
struct InstructionRam {
    Instruction entries[1024];
};
static_assert(sizeof(InstructionRam) == kInstructionWindowBytes, "InstructionRam size drift");

// Host-visible shared input/output registers.
struct SharedIoBlock {
    std::uint32_t data;
    std::uint32_t length;
    std::uint32_t status;
    std::uint32_t capacity;
    std::uint8_t reserved_0[32752];
};
static_assert(sizeof(SharedIoBlock) == kSharedIoWindowBytes, "SharedIoBlock size drift");
static_assert(offsetof(SharedIoBlock, data) == kSharedIoData, "SharedIoBlock.data offset drift");
static_assert(offsetof(SharedIoBlock, length) == kSharedIoLength, "SharedIoBlock.length offset drift");
static_assert(offsetof(SharedIoBlock, status) == kSharedIoStatus, "SharedIoBlock.status offset drift");
static_assert(offsetof(SharedIoBlock, capacity) == kSharedIoCapacity, "SharedIoBlock.capacity offset drift");

// Write-only key vault registers.
struct KeyVaultBlock {
    std::uint32_t data;
    std::uint32_t index;
    std::uint32_t commit;
    std::uint32_t status;
    std::uint32_t zeroize;
    std::uint8_t reserved_0[4076];
};
static_assert(sizeof(KeyVaultBlock) == kKeyVaultWindowBytes, "KeyVaultBlock size drift");
static_assert(offsetof(KeyVaultBlock, data) == kKeyVaultData, "KeyVaultBlock.data offset drift");
static_assert(offsetof(KeyVaultBlock, index) == kKeyVaultIndex, "KeyVaultBlock.index offset drift");
static_assert(offsetof(KeyVaultBlock, commit) == kKeyVaultCommit, "KeyVaultBlock.commit offset drift");
static_assert(offsetof(KeyVaultBlock, status) == kKeyVaultStatus, "KeyVaultBlock.status offset drift");
static_assert(offsetof(KeyVaultBlock, zeroize) == kKeyVaultZeroize, "KeyVaultBlock.zeroize offset drift");

// Bring-up registers and the one-way OTP/eFuse array.
struct ReservedBlock {
    std::uint32_t scratch;
    std::uint32_t magic;
    std::uint32_t se_status;
    std::uint32_t se_domain;
    std::uint32_t se_counter;
    std::uint32_t se_counter_target;
    std::uint32_t se_otp_floor;
    std::uint32_t se_otp_floor_value;
    std::uint32_t se_error;
    std::uint8_t reserved_0[2012];
    std::uint8_t otp[2048];
};
static_assert(sizeof(ReservedBlock) == kReservedWindowBytes, "ReservedBlock size drift");
static_assert(offsetof(ReservedBlock, scratch) == kReservedScratch, "ReservedBlock.scratch offset drift");
static_assert(offsetof(ReservedBlock, magic) == kReservedMagic, "ReservedBlock.magic offset drift");
static_assert(offsetof(ReservedBlock, se_status) == kSeStatus, "ReservedBlock.se_status offset drift");
static_assert(offsetof(ReservedBlock, se_domain) == kSeDomain, "ReservedBlock.se_domain offset drift");
static_assert(offsetof(ReservedBlock, se_counter) == kSeCounter, "ReservedBlock.se_counter offset drift");
static_assert(offsetof(ReservedBlock, se_counter_target) == kSeCounterTarget, "ReservedBlock.se_counter_target offset drift");
static_assert(offsetof(ReservedBlock, se_otp_floor) == kSeOtpFloor, "ReservedBlock.se_otp_floor offset drift");
static_assert(offsetof(ReservedBlock, se_otp_floor_value) == kSeOtpFloorValue, "ReservedBlock.se_otp_floor_value offset drift");
static_assert(offsetof(ReservedBlock, se_error) == kSeError, "ReservedBlock.se_error offset drift");
static_assert(offsetof(ReservedBlock, otp) == kOtpOffset, "ReservedBlock.otp offset drift");

// Structural invariants

static_assert(kCsrWindowOffset + kCsrWindowBytes <= kMailboxWindowOffset, "window overlap");
static_assert(kMailboxWindowOffset + kMailboxWindowBytes <= kInstructionWindowOffset, "window overlap");
static_assert(kInstructionWindowOffset + kInstructionWindowBytes <= kSharedIoWindowOffset, "window overlap");
static_assert(kSharedIoWindowOffset + kSharedIoWindowBytes <= kKeyVaultWindowOffset, "window overlap");
static_assert(kKeyVaultWindowOffset + kKeyVaultWindowBytes <= kReservedWindowOffset, "window overlap");
static_assert(kReservedWindowOffset + kReservedWindowBytes <= kAcceleratorWindowBytes, "window outside accelerator range");
static_assert(kH2dRingBytes == kH2dRingEntries * kH2dRingEntryBytes, "h2d_ring ring size drift");
static_assert(kH2dRingOffset % 4u == 0u, "h2d_ring alignment");
static_assert(kMailboxPayloadOffset % 4u == 0u, "mailbox_payload alignment");
static_assert(kD2hRingBytes == kD2hRingEntries * kD2hRingEntryBytes, "d2h_ring ring size drift");
static_assert(kD2hRingOffset % 4u == 0u, "d2h_ring alignment");
static_assert(kOtpOffset % 4u == 0u, "otp alignment");
static_assert(kOtpAbsoluteOffset + kOtpBytes <= kMailboxWindowOffset || kOtpAbsoluteOffset >= kMailboxWindowOffset + kMailboxWindowBytes, "OTP must not live in the mailbox window");

} // namespace regs
} // namespace pqforge

#endif // PQFORGE_HAL_REGS_HPP
