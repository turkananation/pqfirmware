# Layered firmware API reference

Status: host simulation and QEMU bring-up only. No hardware has been tested,
no firmware product exists, and no MISRA, FIPS, CC or EUCC compliance is
claimed. This document describes what the code declares and what the tests
exercise; it does not add a claim.

Scope: the layered tree under `include/pqfw/` and its implementations under
`src/` (`src/{crypto,fips,protocol,boot,fault,app}/` plus
`src/hal/accelerator.cpp`; `core/` and `abi/` are header-only). The separate
original host-simulation tree (`include/pqfirmware/`, `src/*.cpp`) is
documented by the root `README.md` and is not repeated here.

The dependency rules between layers are enforced by
`scripts/check_layer_deps.py` and described in `docs/ARCHITECTURE.md`. A layer
may use only the layers below it; this document is organized in that order.

Conventions used by every layer:

- C++17, compiled with `-fno-exceptions -fno-rtti`; errors are values, never
  exceptions.
- `pqfw::Result<T>` (`include/pqfw/core/result.hpp`) is the error type. It is
  `[[nodiscard]]`, never allocates and never throws.
- `pqfw::Error` is an internal vocabulary. It is deliberately not a foreign
  ABI value; the `abi/` layer mirrors foreign values and the consuming layer
  maps them (`docs/ARCHITECTURE.md`).
- Containers are fixed-capacity. The capacities live in
  `include/pqfw/config.hpp` (`kMaxKeySlots`, `kMaxCommands`, ...).
- `pqfw::trap()` (`__builtin_trap`) is reserved for an already-violated
  invariant on a security path, not for input validation.

---

## core/

Header-only: `include/pqfw/core/{types,result,span,ct,zeroize,crc32c,static_asserts}.hpp`.

Purpose: the freestanding vocabulary every other layer builds on - fixed-width
integers, checked arithmetic, `Result`, bounded spans, constant-time helpers,
guaranteed zeroization and CRC-32C.

| Type / function | Where | What it is |
| --- | --- | --- |
| `u8` ... `u64`, `i8` ... `i64`, `usize`, `uptr` | `types.hpp` | Fixed-width vocabulary |
| `trap()` | `types.hpp` | Fail-closed halt for violated invariants |
| `add_overflow32`, `mul_overflow32`, `align_up32` | `types.hpp` | Checked arithmetic; return `true`/`false` on overflow |
| `popcount32`, `hamming_distance32`, `rotate_left32`, `low_mask32`, `is_power_of_two` | `types.hpp` | Bit helpers used by the FSM and counters |
| `read_be16/32`, `write_be16/32`, `read_le16/32`, `write_le16/32` | `types.hpp` | Endian-explicit wire helpers |
| `Error` | `result.hpp` | Internal error vocabulary (`kNone` ... `kBusy`) |
| `Result<T>`, `Result<void>` | `result.hpp` | Value-or-error; `is_ok`, `is_err`, `error`, `value`, `value_or` |
| `Span<T>`, `ByteSpan`, `ConstByteSpan` | `span.hpp` | Non-owning bounded view |
| `read_be16` ... `write_le32` (span overloads) | `span.hpp` | Bounds-checked field access returning `Result` |
| `ct_mask`, `ct_is_zero32`, `ct_equal32`, `ct_select32`, `ct_equal_bytes`, `ct_copy_if` | `ct.hpp` | Branch-free helpers |
| `secure_zeroize`, `secure_zeroize_array`, `is_zeroized`, `Zeroizing<T>` | `zeroize.hpp` | 0xAA -> 0x55 -> 0x00 wipe through `volatile`, plus an RAII guard |
| `crc32c`, `crc32c_update`, `crc32c_words`, `kCrc32cCheck` | `crc32c.hpp` | CRC-32C (Castagnoli), bitwise, no table |
| Compile-time environment checks | `static_asserts.hpp` | Fails the build if exceptions/RTTI are on, byte/pointer sizes differ, the stack budget changed or the payload bound no longer fits 16 bits |

Error model: functions that can fail return `Result<T>`; `operator[]` and
`Result::value()` trap on a violated precondition instead of returning garbage.

Ownership and lifetime: `Span` never owns its bytes; `Result` owns its value;
`Zeroizing<T>` owns one trivially copyable value and wipes it on destruction.
It is non-copyable and non-movable, so a secret is never duplicated implicitly.

Minimal example (`tests/unit/test_core.cpp`, `test_result_and_span`):

```cpp
pqfw::Result<pqfw::u32> good(7U);
PQFW_CHECK(good.is_ok());
PQFW_CHECK(good.value() == 7U);
pqfw::Result<pqfw::u32> bad(pqfw::Error::kOutOfRange);
PQFW_CHECK(bad.is_err());
PQFW_CHECK(bad.value_or(9U) == 9U);

std::array<pqfw::u8, 8> storage{};
pqfw::Span<pqfw::u8> span(storage.data(), storage.size());
const pqfw::Result<pqfw::Span<pqfw::u8>> sub = span.subspan(2U, 4U);
PQFW_CHECK(sub.is_ok());
PQFW_CHECK(span.subspan(9U, 0U).is_err());
```

---

## hal/

Header-only hardware contracts: `include/pqfw/hal/{i_mmio,i_clock,i_entropy,i_ipc,i_nvm,i_otp,i_reset,i_tamper,i_watchdog,accelerator}.hpp`.

Purpose: define what a platform must provide, without any policy. A BSP
implements these interfaces; upper layers hold references to them.

| Interface | Operations | Notes |
| --- | --- | --- |
| `IMmio` | `read32`, `write32`, `read_bytes`, `write_bytes`, `window_bytes` | Offsets are byte offsets inside the target window; every implementation must bounds- and alignment-check them |
| `IClock` | `now_ticks`, `ticks_per_second`, `deadline_after_ms`, `expired` | Deadline helper uses checked arithmetic and returns `kOverflow` |
| `IEntropy` | `get_bytes`, `health`, `min_entropy_bits_per_byte`, `zeroize` | Raw source only; `EntropyHealth` is `kReady`, `kNotSeeded`, `kStartupTestFailed`, `kContinuousTestFailed`, `kStalled` |
| `IIpc` | `send`, `receive`, `pending` | One 32-bit word per operation; full/empty is `kBusy` |
| `INvm` | `read`, `write`, `erase`, `sync`, `capacity_bytes` | `sync` must flush and verify a committed write |
| `IOtp` | `read_word`, `burn_word`, `word_count`, `is_locked` | Bits only go 0 -> 1; clearing a bit is rejected |
| `IReset` | `cause`, `clear_cause`, `request_system_reset`, `request_zeroize_reset` | `ResetCause` is `kPowerOn` ... `kUnknown` |
| `ITamper` | `status`, `enable`, `clear` | `TamperSource` is a bitmask; clear only after zeroization |
| `IWatchdog` | `configure`, `kick`, `expired`, `kicks` | Windowed: kicking early is also a violation |
| Accelerator contracts | `Descriptor`, `Completion`, `DescriptorRing`, `CompletionRing`, `IDoorbell`, `MmioDoorbell`, `IrqDelivery`, `IAccelerator`, `IKernelAccelerator`, `SoftwareAccelerator`, `CsrStubAccelerator`, `PqcoreSoftwareKernel` | 32-byte descriptor / 16-byte completion ABI 1; SPSC rings with CRC-32C side-band in firmware RAM; a kernel that cannot execute an operation returns `kUnsupported` instead of an approximate answer |

Error model: every fallible call returns `Result<T>`. A driver must never
synthesize data on failure: an unhealthy entropy source returns
`kEntropyFailure`, a full IPC channel `kBusy`, an unsupported accelerator
operation `kUnsupported`.

Ownership and lifetime: all hardware contracts are pure abstract classes with
a protected, non-virtual destructor. They are statically owned and are never
destroyed through a base pointer (`docs/ARCHITECTURE.md` section 2). Objects
such as `DescriptorRing` and `MmioDoorbell` hold references to the `IMmio` /
`IDoorbell` they use, so those must outlive them; the classes are non-copyable
and non-movable.

Minimal example (`tests/unit/test_sim_drivers.cpp`, clock and deadline
arithmetic through `hal::IClock`):

```cpp
pqfw::bsp::SimClock clock(1000000U);
pqfw::Result<pqfw::u64> deadline = clock.deadline_after_ms(10U);
PQFW_CHECK(deadline.is_ok());
PQFW_CHECK(deadline.value() == 10000U);
PQFW_CHECK(!clock.expired(deadline.value()));
clock.advance(10000U);
PQFW_CHECK(clock.expired(deadline.value()));
```

---

## abi/

Header-only mirrors of foreign C ABIs:
`include/pqfw/abi/{pqcore_ffi,pqforge_hal_regs,pqfoundry_wire}.hpp`.

Purpose: keep every foreign constant, struct layout and status code in one place, with compile-time drift assertions, so no layer renumbers an ABI by accident.

| Header | What it mirrors |
| --- | --- |
| `pqcore_ffi.hpp` | The PQCore C ABI: status codes, ABI version, lifecycle states, entropy classes, ML-KEM/ML-DSA sizes, `PqcoreError`, `PqcoreModule`, `PqcoreServiceOutput`, `PqcoreBuffer`, `PqcoreConstBuffer`, the C entry points the binding uses, and `PqcoreEngineApi` |
| `pqforge_hal_regs.hpp` | The regenerated PQForge HAL register contract, aliased as `abi::hal_regs`; accelerator geometry, descriptor/completion sizes, ring geometry and `kVersionValue` |
| `pqfoundry_wire.hpp` | The provisioning/ceremony wire contract: status codes, ceremony states, approval/outcome/policy structs and the entry points the scaffold binds |

Error model: foreign status values are kept exactly (`kPqcoreOk == 0`,
negative failures). They are not translated here; the consumer maps them into
`pqfw::Error` (for example `map_pqcore_error` in
`src/boot/pqcore_providers.cpp`).

Ownership and lifetime: `PqcoreModule` and other handles are opaque integers
(zero is never valid). Buffer descriptors are caller-owned raw pointer/length
pairs borrowed only for the duration of one call; nothing in `abi/` owns,
frees or validates them.

Minimal example (`tests/unit/test_mmio.cpp`, register geometry from the
generated contract):

```cpp
PQFW_CHECK(pqfw::abi::hal_regs::kDescriptorSlotBytes == 32U);
PQFW_CHECK(pqfw::abi::hal_regs::kCompletionSlotBytes == 16U);
PQFW_CHECK(pqfw::abi::hal_regs::kH2dRingEntries == 64U);
PQFW_CHECK(pqfw::abi::hal_regs::kD2hRingEntries == 64U);
```

---

## crypto/

Headers in `include/pqfw/crypto/`, sources in `src/crypto/`.

Purpose: the cryptographic service front end, the entropy bus front end, the
DRBG manager, key-slot bookkeeping and stateful-signature state storage. The
cryptographic boundary stays in `pqcore-module`; this layer calls it through
`abi/` and never re-implements it.

| Type | Main operations | Notes |
| --- | --- | --- |
| `CryptoService` | `execute(ServiceId, in, out) -> Result<CryptoOutcome>`, `is_approved` | Dispatcher over an injected `ICryptoBackend`; `StubCryptoBackend` returns `kUnsupported` for everything |
| `ServiceId` | `is_approved_algorithm`, `is_deterministic` | Classification only; the test echo is never approved |
| `EntropyManager` | `fill`, `is_ready`, `health`, `requests`, `zeroize` | `kMaxRequestBytes = 256`; refuses when the source is not `kReady` |
| `DrbgManager` | `initialize`, `generate`, `request_reseed`, `is_latched`, counters | `kReseedInterval = 64`, `kSeedBytes = 48`; any failure latches and later calls return `kFaultLatched` |
| `EntropySourceDeclaration` | - | Integrator declaration (`source_class`, `assessed_min_entropy_bits`), not an entropy assessment |
| `KeySlotTable` | `allocate`, `retire`, `release`, `lookup` | One-based handles, `Free -> Active -> Retired`, `kSlots = kMaxKeySlots` (8) |
| `KeyVault` | `store`, `secret`, `kind`, `release`, `zeroize_all`, `live_slots` | Secret bytes live only in caller-supplied CSP storage (3 slots x 4896 B, checked against the 16 KiB CSP region); handles index them; `kind` is the typed algorithm of a handle |
| `PqcoreKeyService` | `bind`, `execute`, `zeroize_all`, `fault_latched` | ML-DSA 44/65/87 keygen/sign/verify, ML-KEM 512/768/1024 keygen/encaps/decaps, SLH-DSA-128f keygen/sign/verify and key export/release over vault handles; entropy declared per randomized op and latched on failure |
| `NvmJournal` | `initialize`, `provision`, `reserve`, `commit`, `abort`, `advance_floor` | Two-slot authenticated journal, `kRecordBytes = 384`, `kFloorBlockSize = 1024`; `ReservationToken` is move-only |
| `LmsStateStore` | `initialize`, `reserve_next`, `burn`, `commit`, `abort` | 16-byte self-describing record; a torn record retires the store |
| `IJournalMac` | `compute(key_handle, data, out)` | Production binding is PQCore HMAC-SHA-256; the test MAC is explicitly not cryptographic |
| `PqcoreCryptoBackend` | `execute` | Binds only SHA-256 and random bytes; everything else is `kUnsupported` |
| `CastRunner`, `PctRunner` | `run_all`, `run`, `run_engine` | Known-answer and pairwise-consistency runners |

Error model: `Result<T>` everywhere, fail closed. The entropy path returns
`kEntropyFailure`; the DRBG latches (`kFaultLatched`); the journal returns
`kRollback` when the index is below the OTP floor and refuses to operate
without an active MAC key slot; the LMS store returns `kIntegrityFailed` for a
torn record and retires itself.

Ownership and lifetime: sources, backends, key tables and MAC implementations are held by reference and must outlive the object that uses them; the classes are non-copyable. `ReservationToken` is move-only - moving invalidates the source token - so a reservation cannot be duplicated. All state lives in fixed-size members; there is no heap.

Minimal example (`tests/unit/test_crypto.cpp`,
`test_entropy_manager_boundary`):

```cpp
pqfw::bsp::SimEntropy source(0x99U);
pqfw::crypto::EntropyManager manager(source);
std::array<pqfw::u8, 8> bytes{};
PQFW_CHECK(manager.fill(pqfw::ByteSpan(bytes.data(), bytes.size())).is_ok());

source.set_health(pqfw::hal::EntropyHealth::kContinuousTestFailed);
PQFW_CHECK(manager.fill(pqfw::ByteSpan(bytes.data(), bytes.size())).error() ==
           pqfw::Error::kEntropyFailure);
```

---

## fips/

Headers in `include/pqfw/fips/`, sources in `src/fips/`.

Purpose: the 140-3-shaped lifecycle - a table-driven state machine with
dual-rail state storage, a redundant error latch, the 64-bit service
indicator, the self-test schedule and the bounded zeroization walk. It is a
firmware lifecycle model, not a validated module.

| Type | Main operations | Notes |
| --- | --- | --- |
| `FipsFsm` | `process(FipsEvent)`, `state`, `is_operational`, `is_faulted`, `is_consistent`, `service_executable` | Illegal events latch a fault; `service_executable` requires Operational, consistent copies, healthy entropy, integrity OK and no zeroize latch |
| `FipsState`, `FipsEvent`, `kTransitions`, `kTransitionCount` | - | The transition table lives in `src/fips/fsm.cpp` |
| `min_state_hamming_distance`, `min_dual_rail_hamming_distance` | - | 12 for the documented 32-bit constants, 24 for the stored dual-rail word |
| `ErrorLatch` | `latch`, `value`, `is_consistent`, `requires_zeroize`, `clear(zeroize_completed)` | Sticky; a corrupted pair can be reported but never cleared back to clean |
| `ServiceIndicator` | `make`, `from_pqcore_indicator`, `approved`, `status`, `state_ordinal_value`, `reserved_clear` | One conversion point for pqcore's opposite polarity |
| `SelfTestSchedule` | `next_due`, `mark_run`, `result`, `all_boot_tests_passed`, `any_failed` | Fixed table of 8 tests |
| `ZeroizeController` | `add_region`, `zeroize_all`, `is_zeroized`, `region_count` | Writes 0xAA -> 0x55 -> 0x00 through `volatile` and verifies the read-back |

Error model: `FipsFsm::process` returns `kInvalidState` for an event with no
table entry (and faults), `kIntegrityFailed` when the dual-rail copies
disagree or the state is unknown, and `kFaultLatched` once faulted.
`ErrorLatch::clear` refuses without a completed zeroization and refuses
permanently if the latch recorded its own corruption. `ZeroizeController`
fails the whole walk closed if any region does not read back as zero.

Ownership and lifetime: these are value types except `ZeroizeController`,
which is non-copyable and stores raw addresses of registered regions - the
regions must outlive it. Secrets held in a scope should use
`core::Zeroizing<T>`.

Minimal example (`tests/unit/test_fips.cpp`, `test_fsm_legal_sequence`):

```cpp
pqfw::fips::FipsFsm fsm;
PQFW_CHECK(fsm.process(pqfw::fips::FipsEvent::kResetVectorComplete).is_ok());
PQFW_CHECK(fsm.process(pqfw::fips::FipsEvent::kClockStable).is_ok());
PQFW_CHECK(fsm.process(pqfw::fips::FipsEvent::kIntegrityPass).is_ok());
PQFW_CHECK(fsm.process(pqfw::fips::FipsEvent::kSelfTestsPass).is_ok());
PQFW_CHECK(fsm.is_operational());
PQFW_CHECK(fsm.service_executable(true, true, false));
```

---

## protocol/

Header-only: `include/pqfw/protocol/`, with the codec, stream decoder and router sources in `src/protocol/`.

Purpose: speak the PQForge HAL transport v1 frame format and dispatch commands, with bounded buffers and explicit rejection of every malformed input.

| Type | Main operations | Notes |
| --- | --- | --- |
| `FrameCodec` | `encode(FrameView, out) -> Result<usize>`, `decode(bytes) -> Result<FrameView>`, `is_known_kind` | Header is 12 bytes: magic `0x5046`, version 1, kind, sequence, payload length, reserved; CRC-32C covers header and payload |
| `FrameKind` | `kRequest`, `kResponse`, `kInterrupt`, `kError` | - |
| `FrameStreamDecoder` | `push(byte)`, `flush`, `rebind`, counters | Byte-stream resynchronization on `0x50 0x46`; handler is a plain function pointer |
| `CommandRouter` | `register_handler(id, handler, context)`, `process(request, response) -> Result<usize>` | Command id is the first two payload bytes, big-endian; fixed handler table `kMaxCommands` |
| `SpscRing<T, Capacity>` | `push`, `pop`, `empty`, `full`, `size`, `clear` | Acquire/release, one producer, one consumer, `capacity() == Capacity - 1` |
| `ReplayWindow` | `accept(sequence) -> Outcome`, `is_seen`, `highest`, `bitmap` | 64-bit sliding window; `kAccepted`, `kReplay`, `kTooOld`, `kInvalid`; not yet wired into the layered router |
| `AuditLog` | `append`, `at`, `verify_chain`, `head` | Fixed capacity with a CRC-32C hash chain; oldest record dropped when full; not yet wired into the session |

Error model: `FrameCodec::decode` returns `kInvalidLength` for truncated or
extended frames, `kInvalidArgument` for bad magic/kind/reserved, `kUnsupported`
for an unknown version, `kOutOfRange` for an oversized payload and
`kCrcMismatch` for a bad checksum. The router returns `kNotFound` for an
unknown command; handler errors propagate. `SpscRing` and the replay window
report state through return values, not errors.

Ownership and lifetime: `FrameView::payload` is a view into the caller's bytes
and is valid only while those bytes are. `FrameStreamDecoder` owns its fixed
`kMaxFrameBytes` buffer and never allocates. `CommandRouter` stores handler and
context pointers without owning them. `SpscRing` owns its storage; producer
and consumer must be single.

Minimal example (`tests/unit/test_protocol.cpp`, `test_frame_roundtrip`; the
`build_frame` helper wraps `FrameCodec::encode`):

```cpp
std::array<pqfw::u8, pqfw::kMaxFrameBytes> buffer{};
const std::array<pqfw::u8, 3> payload{1U, 2U, 3U};
const pqfw::usize length =
    build_frame(pqfw::protocol::FrameKind::kRequest, 42U,
                pqfw::ConstByteSpan(payload.data(), payload.size()),
                pqfw::ByteSpan(buffer.data(), buffer.size()));

const pqfw::Result<pqfw::protocol::FrameView> decoded =
    pqfw::protocol::FrameCodec::decode(
        pqfw::ConstByteSpan(buffer.data(), length));
PQFW_CHECK(decoded.is_ok());
PQFW_CHECK(decoded.value().sequence == 42U);
PQFW_CHECK(decoded.value().payload.size() == payload.size());
```

---

## boot/

Headers in `include/pqfw/boot/`, sources in `src/boot/`.

Purpose: the signed image format and its verification policy, the boot-stage
chain, anti-rollback, measured boot, attestation quotes, A/B update,
device lifecycle and the signed-leaf handoff.

| Type | Main operations | Notes |
| --- | --- | --- |
| `ImageHeader`, `SignatureDescriptor`, `SignatureAlgorithm` | `parse_image_header`, `serialize_image_header`, `validate_image_header`, `compute_header_crc32c`, `parse/write_signature_descriptor` | 256-byte header, big-endian; algorithms `kMlDsa65`, `kMlDsa87`, `kLms`, `kHss` |
| `ImageVerifier` | `verify(image, expected_sku_mask) -> Result<VerifiedImage>` | Hash and signature are injected interfaces (`IHashProvider`, `ISignatureVerifier`); `StubSignatureVerifier` returns `kUnsupported` |
| `verify_signed_image` | Binds `PqcoreHashProvider` + `PqcoreSignatureVerifier` and runs the verifier | One call for a boot stage |
| `BootChain`, `BootStage`, `is_valid_handoff` | `current`, `advance`, `is_terminal` | Fixed BootRom -> Stage1 -> Stage2 -> Application order |
| `AntiRollback` | `initialize`, `current`, `check`, `commit`, `is_poisoned` | 32-bit thermometer-coded OTP counter, maximum 31 |
| `MeasurementLog` | `extend`, `final_digest`, `seal`, `at` | Stage numbers must strictly increase; sealed logs cannot be extended |
| `QuoteBody`, `sign_quote`, `verify_quote`, `build_quote_body`, `ISignatureSigner` | Quote encode/decode and signing | 80-byte body: version, SVN, stage count, algorithm, 32-byte nonce, 32-byte measurement digest |
| `AbUpdateManager` | `initialize`, `select_boot_slot`, `confirm_boot`, `fail_boot`, `stage_update`, `activate_staged`, `invalidate`, `rollback_to_recovery` | Two 140-byte metadata copies with generation + CRC; A/B/Recovery slots; bounded trial boots |
| `DeviceLifecycle` | `initialize`, `state`, `advance_to`, `lock_debug`, `debug_locked`, `require_debug_locked`, `enter_production`, `production`, `fault_injection_allowed` | Three one-way fuse words; forward-only states |
| `JournalHandoff`, `ILeafSigner`, `HandoffCrashPoint` | `run_once`, crash-point selection, fault-injection hooks | reserve -> guarded compare -> sign -> commit with CFI chaining |

Error model: `Result<T>`. The image path distinguishes `kIntegrityFailed`
(payload hash mismatch), `kAuthenticationFailed` (signature rejection),
`kPolicyDenied` (SKU mismatch), `kUnsupported` (unknown header version or
algorithm), `kInvalidLength` and `kOutOfRange`. `BootChain::advance` returns
`kInvalidState` for a skip, regression, repeat or unknown stage.
`AntiRollback::check` returns `kRollback`; `commit` returns `kOverflow` above
the counter limit and poisons the instance on a torn burn. `AbUpdateManager`
fails closed with `kIntegrityFailed` when both metadata copies are corrupt.

Ownership and lifetime: the verifier holds references to the hash and
signature providers; the public key is borrowed for the lifetime of
`PqcoreSignatureVerifier`. `MeasurementLog` is fixed-capacity and a quote is
produced only from a sealed, non-empty log. `AbUpdateManager` references the
NVM and the `AntiRollback` counter. Test images are `inline constexpr` arrays
in `bsp/qemu_riscv32/signed_test_image*.hpp`.

Minimal example (`tests/unit/test_boot.cpp`, `test_anti_rollback_counter`):

```cpp
pqfw::bsp::SimOtp otp;
PQFW_CHECK(otp.burn_word(5U, pqfw::boot::AntiRollback::encode_counter(3U)).is_ok());
pqfw::boot::AntiRollback counter(otp, 5U);
PQFW_CHECK(counter.initialize().is_ok());
PQFW_CHECK(counter.current().value() == 3U);
PQFW_CHECK(counter.check(3U).is_ok());
PQFW_CHECK(counter.check(2U).error() == pqfw::Error::kRollback);
```

How a signed image is produced and verified is documented in
`docs/IMAGE_SIGNING.md`.

---

## fault/

Headers in `include/pqfw/fault/`, sources in `src/fault/`.

Purpose: contain faults - CFI-guarded dispatch, redundant latching,
redundant comparison, stack canary, MPU/PMP policy and architecture-neutral
trap classification.

| Type | Main operations | Notes |
| --- | --- | --- |
| `FaultCode` | Bitmask | Illegal instruction, load/store, stack overflow, canary, CFI, MPU, redundancy, watchdog, tamper, self-test, boot verify, zeroize, unknown |
| `FaultHandler`, `IFaultResponder` | `handle(code, cfi_token) -> FaultAction`, `latched`, `is_consistent`, `clear(zeroize_completed)` | A bad token is escalated to a CFI fault; the response runs before returning |
| `FaultAction` | `kHalt`, `kReset`, `kZeroizeAndReset` | - |
| `CfiTokenGuard`, `CfiScopeGuard`, `cfi_mix` | `step`, `validate`, `disarm`, `valid` | Order-sensitive mixer `rotate_left(token ^ step, 7) + 0x9E3779B9` |
| `Redundant<T>`, `constant_time_redundant_equal` | `value`, `set`, `is_consistent` | A corrupted pair is never laundered into a good value |
| `StackCanary`, `check_canary`, `canary_value`, `paint_stack`, `measure_stack_used` | - | Canary checked on scope exit; painting measures high-water |
| `MpuPolicy`, `MpuRegion`, `MpuAccess`, `make_default_policy` | `add_region`, `validate`, `apply` | Host `apply()` is `kUnsupported`; no writable-and-executable region |
| `decide_trap`, `fault_code_for_exception`, `TrapDecision` | - | Maps an architecture cause to timer tick, service call or `FaultCode` |

Error handling: `FaultHandler::handle` returns an action instead of an error;
`clear` returns `Result` and requires a completed zeroization.
`MpuPolicy::add_region`/`validate` return `Result` (`kInvalidArgument`,
`kPolicyDenied`, `kOutOfRange`); `apply` is target-specific.

Ownership and lifetime: `FaultHandler` holds `IFaultResponder&`, which must
outlive it. `Redundant<T>` is a value type. `StackCanary` holds a pointer to
its guard word for its scope and is non-copyable. `MpuPolicy` owns a fixed
array of regions.

Minimal example (`tests/unit/test_fault.cpp`, `test_fault_handler_latching`):

```cpp
class RecordingResponder final : public pqfw::fault::IFaultResponder {
 public:
  void request_zeroize() noexcept override { ++zeroize; }
  void request_reset() noexcept override { ++reset; }
  pqfw::u32 zeroize = 0U;
  pqfw::u32 reset = 0U;
};

RecordingResponder responder;
pqfw::fault::FaultHandler handler(responder);
PQFW_CHECK(handler.handle(pqfw::fault::FaultCode::kCanary,
                          pqfw::fault::kFaultCfiFinal) ==
           pqfw::fault::FaultAction::kZeroizeAndReset);
PQFW_CHECK(responder.zeroize == 1U);
PQFW_CHECK(handler.clear(true).is_ok());
```

---

## app/

Headers in `include/pqfw/app/`, sources in `src/app/`.

Purpose: bind the layers together for a product session - the framed command
session over a byte transport, the attestation command policy, the tamper and
fault response wiring, and the C entry points a BSP startup calls.

| Type / entry point | Main operations | Notes |
| --- | --- | --- |
| `CommandSession` | `configure`, `initialize`, `feed`, `feed_bytes`, `responses`, `router`, `decoder`, `zeroize_secrets` | Built-ins: echo `0x0001`, version `0x0002`, quote `0x0003`, key service `0x0010`-`0x0016`; static storage, configured once |
| `SessionConfig` | - | Engine table, module handle, signer hooks, measured image and SVN, optional key service and key vault |
| `KeyServiceCommands` | `bind`, `register_commands`, `zeroize_all`, `handle_command` | Keygen/sign/verify/export-public/KEM/release over vault handles; secrets never cross the command boundary |
| `AttestationService`, `QuoteSignerHooks`, `FunctionSigner` | `bind`, `handle`, `handle_command`, `register_attestation_command` | Sealed log, 32-byte nonce, one quote per boot |
| `ZeroizeFaultResponder` | `add_key_slot`, `request_zeroize`, `request_reset`, counters | RAM regions first, key slots retired only after the walk verified |
| `TamperMonitor` | `poll() -> FaultAction`, `events` | Tamper source -> CFI-guarded `FaultHandler` |
| `pqfw_app_main`, `pqfw_app_verify_image`, `pqfw_app_trap_dispatch`, `pqfw_app_entropy_check` | C entry points | Defined in `src/app/main_loop.cpp` |
| `pqfw_app_transport_init`, `pqfw_app_transport_feed`, `pqfw_app_transport_responses`, `pqfw_app_transport_zeroize` | C entry points | Defined in `src/app/command_session.cpp` |

Error model: `Result<T>` internally; the C entry points return `int` pass
codes (0 on success, otherwise the `pqfw::Error` value) or the command result.
`CommandSession::initialize` may be called once - a second call returns
`kInvalidState` (tested). The quote command fails closed when signer hooks are
null and refuses a second quote in one boot.

Ownership and lifetime: the session and services are default-constructed
into static storage and bound once at bring-up. They hold pointers or
references to the engine table, signer hooks, measurement log, hash provider
and HAL objects; all of those must outlive them. Everything is non-copyable.

Minimal example (`tests/unit/test_transport.cpp`,
`test_command_session_dispatch`, trimmed; `request_frame`, `feed` and
`capture_writer` are test-local helpers):

```cpp
WriterCapture writer;
pqfw::app::CommandSession session;
session.configure(&capture_writer, &writer);

pqfw::u32 sign_calls = 0U;
const pqfw::app::QuoteSignerHooks hooks{
    pqfw::boot::SignatureAlgorithm::kLms, &test_sign, &sign_calls};
pqfw::abi::PqcoreEngineApi engine{};
engine.module_sha3_256 = &fake_sha3;
const std::array<pqfw::u8, 3> measured{1U, 2U, 3U};
const pqfw::app::SessionConfig config{
    &engine, 0U, &hooks,
    pqfw::ConstByteSpan(measured.data(), measured.size()), 5U};
PQFW_CHECK(session.initialize(config).is_ok());

// Feed one CRC-framed echo request byte by byte; one response is written out.
std::array<pqfw::u8, pqfw::kMaxFrameBytes> frame{};
const std::array<pqfw::u8, 4> echo_body{0xDEU, 0xADU, 0xBEU, 0xEFU};
const pqfw::usize echo_length = request_frame(
    pqfw::app::kCommandEcho,
    pqfw::ConstByteSpan(echo_body.data(), echo_body.size()),
    pqfw::ByteSpan(frame.data(), frame.size()));
feed(session.decoder(), frame.data(), echo_length);
PQFW_CHECK(session.responses() == 1U);
```

The full request/response flow (echo, version, quote, unknown command,
corrupted CRC, second quote) is in `tests/unit/test_transport.cpp`; the key
service commands are in `tests/unit/test_key_service.cpp`.

---

## Cross-layer entry points

A BSP may include only `core/`, `hal/`, `abi/` and `bsp/common/` (layer
matrix), so it reaches `fault/` and `app/` policy through C entry points, the
same pattern as `pqfw_app_main`:

| Entry point | Provided by | Called by |
| --- | --- | --- |
| `pqfw_app_main` | `src/app/main_loop.cpp` | Every startup (`_start` / `Reset_Handler`) |
| `pqfw_app_verify_image` | `src/app/main_loop.cpp` | `bsp/qemu_riscv32/boot.cpp` |
| `pqfw_app_trap_dispatch` | `src/app/main_loop.cpp` | `bsp/qemu_riscv32/traps.cpp` |
| `pqfw_app_entropy_check` | `src/app/main_loop.cpp` | `bsp/qemu_riscv32/boot.cpp` |
| `pqfw_app_transport_init/feed/responses` | `src/app/command_session.cpp` | `bsp/qemu_riscv32/boot.cpp` |

See `docs/PORTING.md` for what a new BSP must supply.
