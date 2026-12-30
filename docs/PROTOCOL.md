# UART command protocol

Status: draft. Host simulation and QEMU only. This document describes what the
code in this repository does; it is not a hardware specification, not a
certification result, and not a statement that the protocol is secure for any
particular deployment.

Everything below is derived from `include/pqfw/protocol/`,
`include/pqfw/app/command_session.hpp`, `src/protocol/`,
`src/app/command_session.cpp`, `src/app/attestation_service.cpp`,
`bsp/qemu_riscv32/uart16550.*`, `tests/unit/test_protocol.cpp` and
`tests/unit/test_transport.cpp`. Where a fact cannot be determined from those
files, this document says so and names the file.

## 1. Overview

The firmware exposes a framed request/response protocol over a byte stream
(the polled 16550 UART on the QEMU RV32 target). The pieces are:

| Component | File | Job |
| --- | --- | --- |
| `Uart16550` | `bsp/qemu_riscv32/uart16550.*` | Owns the UART registers; moves bytes in and out. |
| `FrameStreamDecoder` | `include/pqfw/protocol/frame_stream.hpp`, `src/protocol/frame_stream.cpp` | Finds frame boundaries in a byte stream, validates them, resynchronizes after garbage. |
| `FrameCodec` | `include/pqfw/protocol/frame_codec.hpp`, `src/protocol/frame_codec.cpp` | Encodes and decodes one complete frame. |
| `CommandRouter` | `include/pqfw/protocol/command_router.hpp`, `src/protocol/command_router.cpp` | Dispatches a request frame to a registered handler and encodes the response. |
| `CommandSession` | `include/pqfw/app/command_session.hpp`, `src/app/command_session.cpp` | App-layer policy: wires decoder, router and writer; registers the built-in commands; owns the quote policy. |
| `AttestationService` | `include/pqfw/app/attestation_service.hpp`, `src/app/attestation_service.cpp` | Produces the signed measured-boot quote (`docs/ATTESTATION.md`). |

Data flow for one request:

```text
UART RX byte
  -> FrameStreamDecoder::push(byte)        (frame boundary + structural checks + CRC)
  -> CommandSession::on_frame(frame)
  -> CommandRouter::process(frame, out)     (decode again, dispatch, encode response)
  -> CommandSession writer hook
  -> Uart16550::write_bytes
```

## 2. Frame format

The format is "pqforge_hal transport v1". All multi-byte fields are
big-endian. A frame is `12 + N + 4` bytes for an `N`-byte payload.

| Offset | Size | Field | Value |
| --- | ---: | --- | --- |
| 0 | 2 | magic | `0x5046` (`"PF"`) |
| 2 | 1 | version | `1` |
| 3 | 1 | kind | 1..4 (see below) |
| 4 | 4 | sequence | caller-chosen 32-bit value |
| 8 | 2 | payload length | 0..24576 |
| 10 | 2 | reserved | must be `0` |
| 12 | N | payload | command id and command data |
| 12 + N | 4 | CRC-32C | over bytes `0 .. 12+N-1` |

Frame kinds (`pqfw::protocol::FrameKind`):

| Value | Name | Meaning | Produced by |
| ---: | --- | --- | --- |
| 1 | `kRequest` | host to firmware | host/tool |
| 2 | `kResponse` | firmware to host | `CommandRouter::process` |
| 3 | `kInterrupt` | defined by the codec | nothing in this tree |
| 4 | `kError` | defined by the codec | nothing in this tree |

The codec accepts all four kinds (`FrameCodec::is_known_kind` checks
`1 <= kind <= 4`), but `CommandRouter::process` accepts only `kRequest`, and the
router only ever emits `kResponse`. No firmware source constructs a
`kInterrupt` or `kError` frame; the only construction is in
`tests/unit/test_protocol.cpp`, to exercise the maximum payload size. The
intended meaning and consumer of `kInterrupt` and `kError` are not specified in
the source (`include/pqfw/protocol/frame_codec.hpp` only enumerates them, and
the stream decoder treats all four kinds identically).

Limits come from `include/pqfw/config.hpp`:

| Constant | Value |
| --- | ---: |
| `kFrameHeaderBytes` | 12 |
| `kFrameCrcBytes` | 4 |
| `kMaxPayloadBytes` | 24576 |
| `kMaxFrameBytes` | 24592 |

The 24 KiB payload bound is sized for the largest PQCore C ABI output the
command session can return: the 17,088-byte SLH-DSA-128f signature (plus the
command id and a bounded message for a verify request). It is firmware policy,
not a pqforge_hal constant; the frame length field itself is a `u16`.

## 3. CRC-32C

`include/pqfw/core/crc32c.hpp` defines CRC-32C (Castagnoli):

- reflected polynomial `0x82F63B78`;
- initial value `0xFFFFFFFF`, final complement;
- bitwise, eight iterations per byte, no table;
- check value over ASCII `"123456789"` is `0xE3069283`
  (`kCrc32cCheck`), verified by the unit test (`test_crc32c_vectors`).

The frame CRC covers the 12-byte header and the payload, but not the CRC field
itself. The same primitive is used for the image header, the audit chain, the
A/B update metadata and the NVM journal (with different framing in each).

## 4. Stream decoding and resynchronization

`FrameStreamDecoder` is a byte-at-a-time state machine with a fixed
`kMaxFrameBytes` buffer and no heap. Its states are:

| State | Behaviour |
| --- | --- |
| `kSyncHigh` | Wait for `0x50` (`'P'`). Any other byte increments `discarded_`. |
| `kSyncLow` | Wait for `0x46` (`'F'`). A second `0x50` restarts the candidate; any other byte increments `discarded_` and resets to `kSyncHigh`. |
| `kHeader` | Collect the remaining header bytes. When 12 bytes are present, check version, kind, both reserved bytes and the payload bound. Any failure increments `rejected_` and returns to synchronization. |
| `kBody` | Collect payload and CRC until `12 + N + 4` bytes. Then run the full `FrameCodec::decode`; success increments `accepted_` and invokes the handler (if bound); a handler error increments `handler_failures_`. A decode error increments `rejected_`. Either way the decoder resets to synchronization. |

Details that matter:

- The magic search is what provides resynchronization: after garbage or a bad
  frame, the decoder simply looks for the next `0x50 0x46` pair.
- The declared payload length is checked against `kMaxPayloadBytes` and
  against the buffer size *before* the decoder trusts it.
- `flush()` at end of stream counts a partial frame as one rejection and
  returns to synchronization. A truncated frame therefore produces nothing
  until `flush()`.
- Counters exposed: `accepted()`, `rejected()`, `discarded_bytes()`,
  `handler_failures()`.
- A null handler is legal: frames are still validated and counted
  (`tests/unit/test_transport.cpp`, "A null handler still validates and counts
  frames").

The decoder hands the handler the **complete frame** (header, payload, CRC),
not just the payload.

## 5. Command dispatch

`CommandRouter` owns a fixed table of at most `kMaxCommands` (16) entries.
Each entry is `{id, handler, context, registered}`; handlers are plain function
pointers, so there is no virtual dispatch and no allocation.

- The command id is the first two payload bytes, big-endian (`u16`).
- The remaining payload bytes are the command body.
- A response is encoded with the **same sequence number** as the request and
  kind `kResponse`.

`register_handler` rules:

| Condition | Result |
| --- | --- |
| `handler == nullptr` | `kInvalidArgument` |
| table already has 16 entries | `kOutOfRange` |
| id already registered | `kInvalidArgument` |
| otherwise | entry stored, success |

`process` rules, in order:

| Condition | Result / counter |
| --- | --- |
| frame does not decode | decode error, `rejected_++` |
| kind is not `kRequest` | `kInvalidArgument`, `rejected_++` |
| payload shorter than 2 bytes | `kInvalidLength`, `rejected_++` |
| command id not registered | `kNotFound`, `rejected_++` |
| response buffer smaller than 16 bytes | `kInvalidLength`, `rejected_++` |
| handler returns an error | that error, `rejected_++` |
| handler reports more bytes than the payload area | `kInternal`, `rejected_++` |
| success | response encoded, `dispatched_++` |

The payload area reserved for a handler is
`min(response_frame.size() - 16, 24576)` bytes. With the session's 24592-byte
response buffer this is exactly 24576 bytes.

## 6. Built-in commands

`CommandSession::initialize` registers the transport commands and the
key-service commands (`include/pqfw/app/command_session.hpp`,
`include/pqfw/app/attestation_service.hpp`,
`include/pqfw/app/key_service_commands.hpp`):

| Id | Name | Request body | Response payload |
| ---: | --- | --- | --- |
| `0x0001` | echo | arbitrary bytes | the same bytes, truncated to the response capacity |
| `0x0002` | version | ignored | 4 bytes: major, minor, patch, `0` |
| `0x0003` | quote | exactly 32 nonce bytes | signed quote: 80-byte body followed by the signature |
| `0x0010` | keygen | kind `u8` | handle `u32` followed by the public key |
| `0x0011` | sign | handle `u32` followed by the message | signature |
| `0x0012` | verify | kind `u8`, public key, signature, message | one status byte (`0` verified) |
| `0x0013` | export-public | handle `u32` | public key |
| `0x0014` | kem-encaps | kind `u8` followed by the encapsulation key | handle `u32` followed by the ciphertext |
| `0x0015` | kem-decaps | handle `u32` followed by the ciphertext | handle `u32` |
| `0x0016` | key-release | handle `u32` | one status byte (`0`) |

The version bytes are `0, 2, 0, 0` because `kFirmwareVersionMajor = 0`,
`kFirmwareVersionMinor = 2`, `kFirmwareVersionPatch = 0`
(`include/pqfw/config.hpp`). The trailing byte is zero.

Echo returns `min(request.size(), response.size())` bytes.

### 6.1 Key service commands

`kind` uses the `KeyKind` values: `1` ML-DSA-65, `2` ML-DSA-87, `3`
ML-KEM-768, `5` ML-DSA-44, `6` ML-KEM-512, `7` ML-KEM-1024, `8`
SLH-DSA-128f. Value `4` is a KEM shared secret stored in the vault; it is
never a selector.

Every key command goes through `CryptoService` over `PqcoreKeyService`
(`include/pqfw/crypto/pqcore_key_service.hpp`), never straight to the engine:

- A key is referenced by a 32-bit vault handle. Secrets never appear in a
  request or response; public/encapsulation keys, signatures and ciphertexts
  are public data, and KEM shared secrets are stored in the vault and returned
  as a handle.
- `export-public` returns only the stored public key of a handle.
- Handles are validated on every use: an unknown handle is `kNotFound`, a
  handle of the wrong algorithm (for example a shared secret used to sign) is
  `kInvalidArgument`.
- `key-release` zeroizes the secret before retiring the slot.
- Entropy is declared through the module before each randomized operation; a
  refusal latches the service, zeroizes the vault and returns
  `kEntropyFailure` (every later request is `kFaultLatched`).
- LMS/HSS signing is not exposed: the HSS P0 key-reuse remediation has not
  landed and PQCore's C ABI has no LMS signer.
- FN-DSA and HQC keygen/sign/verify/encaps/decaps are exported by the
  authoritative C ABI (`pqcore_fndsa*`, `pqcore_hqc*`) and are bound in the
  shim engine table and measured by the shim matrix. They remain experimental
  and non-approved (service indicator 1) and are not exposed as `KeyKind`
  selectors in this key service / transport command surface.

## 7. Quote request

The quote command is `0x0003`; the body is exactly 32 bytes (the challenger
nonce). Its response is the signed quote described in `docs/ATTESTATION.md`:
an 80-byte canonical body immediately followed by the signature. There is no
length prefix for the signature; the frame's payload length delimits it.

`AttestationService::handle` enforces, in order:

| Check | Failure |
| --- | --- |
| service bound and signer/hash bound | `kNotInitialized` |
| no quote produced yet this boot | `kBusy` |
| request is exactly `kQuoteNonceBytes` (32) | `kInvalidLength` |
| measurement log sealed and non-empty | `kInvalidState` |
| signing succeeds | the signer's error (for example `kAuthenticationFailed`) |

The one-quote latch is deliberate: the RV32 LMS signer's leaf index is not
durable in this bring-up, so signing twice with the same leaf would undermine a
stateful key (comment in `attestation_service.hpp`). The latch is per
`AttestationService` object and is never cleared at runtime.

Through the UART session the response payload area is 24576 bytes, so at most
24496 signature bytes fit after the 80-byte body. A signer that reports more
than that makes `sign_quote` return `kInternal`. The 1292-byte LMS test
signature and the 3309-byte ML-DSA-65 signature both fit.

## 8. Sequence numbers and replay handling

What the code actually does:

- The frame header carries a 32-bit sequence; the router copies the request
  sequence into the response.
- `CommandSession::on_frame` runs every request frame through a
  `ReplayWindow` (`include/pqfw/protocol/replay_window.hpp`) **before**
  dispatch. The token is `(epoch << 32) | sequence`, where the transport sets
  the epoch (`set_replay_epoch`, default 0). A duplicate is refused as
  `kReplay` and a sequence older than the window as `kRollback`; both increment
  `replayed()` and produce no response. Response frames are not filtered.
- `ReplayWindow` implements a 64-bit sliding window: bit 0 is the highest
  accepted sequence, bit N is `highest - N`; zero is invalid; a newer sequence
  shifts the bitmap. It is unit-tested (`test_protocol.cpp`) and exercised
  through the session (`test_transport.cpp`, `test_key_service.cpp`).
- Because the check precedes dispatch, every command - echo, version, quote
  and all key-service commands - is covered by the same replay and rollback
  policy. The window is in-memory only: it resets with the session, and the
  epoch is what separates transports.
- A separate, older component in the same repository,
  `pqfirmware::CommandRouter` (`include/pqfirmware/command_router.hpp`,
  `src/command_router.cpp`), drives the mailbox/descriptor ring and has its own
  policy: exactly `last + 1`; a replay (`<= last`) latches a sticky fault; a
  gap is rejected without latching; a zeroize strobe resets the sequence. That
  router is not part of the UART command session.

## 9. Session bring-up

The BSP-facing C entry points are in `src/app/command_session.cpp`:

```c
int  pqfw_app_transport_init(const PqcoreEngineApi* engine, PqcoreModule module,
                             Writer write, void* write_context,
                             TransportSignFn sign, void* sign_context,
                             const u8* measured_image, u32 measured_length,
                             u32 image_svn);
void pqfw_app_transport_feed(const u8* data, u32 length);
u32  pqfw_app_transport_responses(void);
void pqfw_app_transport_zeroize(void);
```

- `pqfw_app_transport_init` refuses with `kInvalidArgument` when `engine` is
  null, `write` is null, or it was already called. It configures the session
  writer, builds `QuoteSignerHooks` with algorithm `kLms`, binds the session key
  service to the engine and the CSP vault, and initializes the session.
  Initialization errors are returned as the `int` value of the error.
- `pqfw_app_transport_feed` ignores a null data pointer, otherwise feeds each
  byte to the decoder.
- `pqfw_app_transport_responses` returns the number of response frames
  produced. It is incremented even when no writer is bound (the null-writer
  test in `tests/unit/test_transport.cpp` expects 1).
- `pqfw_app_transport_zeroize` zeroizes every key held by the session; it is
  the reset/tamper hook for the key vault.
- `CommandSession` is a namespace-scope static in that file; the comment says it
  is constant-initialized static storage with no `.init_array`, guard variable
  or heap. The command-session key vault's secret bytes are a plain byte array
  placed in `.csp_ram`; the vault object keeps only metadata and the key
  service's public-key copies are public data in ordinary RAM.
- `CommandSession::initialize` registers the key-service commands even when no
  key service is bound; they then fail closed with `kNotInitialized`. It
  measures `measured_image` as measurement stage `1` when it is non-empty and
  then seals the log. An empty image leaves the log unsealed and empty, so a
  quote request then fails with `kInvalidState`.
- `CommandSession::configure` binds the writer and the decoder handler. The
  header says "safe to call once", but the code has no guard: calling it again
  rebinds both.

## 10. Error codes

The firmware error vocabulary is `pqfw::Error`
(`include/pqfw/core/result.hpp`). The numeric values below are internal and
are deliberately not the pqcore or pqforge_hal ABI values.

| Value | Name | Where it appears in this protocol |
| ---: | --- | --- |
| 1 | `kInvalidArgument` | bad magic, unknown kind, non-zero reserved, unknown frame kind on encode, null handler, duplicate command id, null engine/writer at transport init |
| 2 | `kInvalidLength` | frame shorter than 16, declared length does not match the received size, request payload shorter than 2, response buffer too small, malformed quote nonce |
| 3 | `kOutOfRange` | payload longer than 24576, handler table full |
| 4 | `kOverflow` | audit log sequence exhausted |
| 5 | `kUnsupported` | unsupported frame version |
| 6 | `kNotInitialized` | quote service or signer not bound |
| 7 | `kInvalidState` | session initialized twice, unsealed or empty measurement log |
| 9 | `kIntegrityFailed` | audit chain verification failure |
| 11 | `kAuthenticationFailed` | BSP sign hook failed or returned a negative value |
| 12 | `kInternal` | handler reported more bytes than the payload area; signer length overrun |
| 13 | `kCrcMismatch` | frame CRC mismatch |
| 14 | `kReplay` | quote verifier nonce mismatch |
| 15 | `kRollback` | quote verifier SVN mismatch |
| 20 | `kNotFound` | command id not registered |
| 21 | `kBusy` | second quote request in one boot |

Error mapping by stage:

- `FrameCodec::encode`: unknown kind -> `kInvalidArgument`; payload > 24576 ->
  `kOutOfRange`; output buffer too small -> `kInvalidLength`.
- `FrameCodec::decode`: size < 16 or size != `12+N+4` -> `kInvalidLength`;
  bad magic, unknown kind or non-zero reserved -> `kInvalidArgument`;
  version != 1 -> `kUnsupported`; N > 24576 -> `kOutOfRange`; CRC mismatch ->
  `kCrcMismatch`.
- `FrameStreamDecoder`: no error return; rejects are counted (see section 4).
- `CommandRouter::process`: see section 5.
- `CommandSession::initialize`: `kInvalidState` if already initialized,
  `kInvalidArgument` if the engine is null, otherwise the registration,
  binding or measurement error.
- Quote service: see section 7; the verifier errors are in
  `docs/ATTESTATION.md`.

## 11. UART hardware contract

`Uart16550` is a polled 16550 for the QEMU `virt` machine:

| Property | Value |
| --- | --- |
| Base address | `0x10000000` |
| Reference clock | 3,686,400 Hz |
| Baud | 115,200 |
| Divisor | `3686400 / (16 * 115200) = 2` |
| Line format | 8N1 |
| Interrupts / DMA | none |

Register offsets are one byte apart:

| Offset | Register | Used for |
| ---: | --- | --- |
| 0 | RBR / THR (DLL with DLAB) | received byte / transmit byte |
| 1 | IER (DLM with DLAB) | interrupts off, divisor high byte |
| 2 | IIR / FCR | FIFO enable and clear |
| 3 | LCR | 8N1, divisor latch |
| 4 | MCR | DTR and RTS |
| 5 | LSR | status |

Initialization order: IER = 0; LCR = `0x80`; DLL = 2; DLM = 0;
LCR = `0x03` (8N1); FCR = `0x07` (enable and reset TX/RX FIFOs);
MCR = `0x03` (DTR|RTS).

Polled operations:

- transmit: wait for LSR bit `0x20` (THR empty), then write the byte;
- `drain`: wait for LSR bit `0x40` (transmitter completely empty);
- receive: if LSR bit `0x01` (data ready) is clear return `false`, otherwise
  read the byte and return `true` (never blocks).

All register accesses go through `bsp/common/reg_accessor.hpp` (`Reg8`), the
single sanctioned integer-to-pointer conversion.

The RV32 bring-up pump (`bsp/qemu_riscv32/boot.cpp`) reads up to 64 bytes per
iteration, feeds them to the session, and stops after the first response or
after 10,000,000 CLINT ticks (one second at the 10 MHz QEMU timebase). It
prints `transport: listening` before waiting because bytes arriving before the
UART FIFO reset are discarded.

## 12. Related protocol components

These live in `include/pqfw/protocol/` but are not part of the UART request
path:

- **`AuditLog`** (`audit_log.hpp`, `src/protocol/audit_log.cpp`): 32 records of
  `{sequence, event, detail, timestamp, chain}`. The chain is CRC-32C over the
  five 32-bit words in big-endian order, seeded with `0xFFFFFFFF` before the
  first record. When full, the oldest record is dropped and its chain value
  becomes the verification seed, so the retained records still verify.
  `sequence` starts at 0 and increments; an append at `0xFFFFFFFF` fails with
  `kOverflow`. `verify_chain()` returns `kIntegrityFailed` on a mismatch;
  `at()` traps on an out-of-range index.
- **`SpscRing<T, Capacity>`** (`spsc_ring.hpp`): single-producer/single-consumer
  ring with one slot reserved to distinguish full from empty, so usable
  capacity is `Capacity - 1`. Indices are atomics with acquire/release
  ordering; `clear()` is a bounded consumer-side drain. In this tree it is
  exercised by the unit test only; the older `pqfirmware` tree defines its own,
  separate `SpscRing` for the accelerator rings.
- **`ReplayWindow`**: described in section 8.

## 13. Worked examples

All CRC values below were computed with the repository's own
`crc32c()` implementation; the `"123456789"` check value reproduced
`0xE3069283`.

Version request, sequence 1, no body (payload is just the command id):

```text
50 46 01 01 00 00 00 01 00 02 00 00 00 02 98 A6 19 C5
|magic|ver|kind| sequence |len | rsv |cmd |  crc     |
```

Version response, sequence 1 (`0.2.0`):

```text
50 46 01 02 00 00 00 01 00 04 00 00 00 02 00 00 E4 E1 E2 6F
```

Echo request, sequence 42, body `DE AD BE EF`:

```text
50 46 01 01 00 00 00 2A 00 06 00 00 00 01 DE AD BE EF 8B 64 44 56
```

Echo response, sequence 42, echoed body:

```text
50 46 01 02 00 00 00 2A 00 04 00 00 DE AD BE EF 59 FE 55 2B
```

Quote request, sequence 7, nonce `00 01 ... 1F`: payload is
`00 03` followed by the 32 nonce bytes (34 bytes, so the frame is
`12 + 34 + 4 = 50` bytes). The response payload is the 80-byte quote body
(version 1, image SVN, stage count, algorithm 3 for LMS, nonce, measurement
digest) followed by the signature. `scripts/run_uart_transport.py` sends
exactly this request and checks magic, version, kind, sequence 7, CRC, quote
version 1, the SVN, a stage count of at least 1, algorithm 3, the echoed nonce
and a 1292-byte LMS signature.

## 14. Security rules

- Every untrusted length is checked before use: payload length against
  24576 and against the buffer at the header stage, total frame length against
  the declared length, command payload against 2 bytes before reading the id,
  quote nonce against exactly 32 bytes.
- Decoding rejects truncated and extended frames, unknown kinds, non-zero
  reserved fields and CRC mismatches.
- No heap and no variable-length array anywhere in the path; all buffers are
  fixed-size members.
- The command table is bounded at 16 entries and duplicate ids are refused.
- A handler that returns an error produces no response frame; the decoder
  counts it as a handler failure and keeps framing.
- The quote command produces at most one quote per boot and fails closed when
  no signer is bound.
- The transport itself provides no replay protection (section 8).

## 15. Non-claims

- No hardware UART was tested; the QEMU 16550 ignores the divisor for output
  (comment in `uart16550.hpp`).
- No claim is made that this protocol is resistant to a malicious host, to
  replayed requests, or to traffic analysis. The code has no transport
  authentication, encryption or replay window wired in.
- The quote's signature is produced by a BSP hook; the UART bring-up uses a
  test LMS key, and the transport test in `tests/unit/test_transport.cpp` uses
  a deterministic fake signer that is not cryptography.
- No FIPS 140-3, CC, EUCC or MISRA compliance is claimed.
- Timing, throughput and UART error behaviour (overrun, framing error,
  break) are not modelled or tested here.
