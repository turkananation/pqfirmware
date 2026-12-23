#!/usr/bin/env python3
"""Replays golden command transcripts on the host and on RV32.

The transcript is a committed JSON file of request frames and their golden
response frames. The same request bytes are replayed through:

  * the host command session (tools/protocol_conformance, built by
    `make -f Makefile.pqfw -f tools/protocol_conformance/host.mk
    protocol-conformance-host`), and
  * the RV32 qemu UART transport (one boot per request).

Both must reproduce the golden response byte-for-byte. Any difference is
printed as a unified diff and fails the run. A --self-test mode mutates one
golden byte and asserts the comparator catches it, so "no diff" is a proven
observation rather than an unchecked default.

Emulation only: the host process and qemu are not the PQForge device.

Usage:
  scripts/ci/protocol_conformance.py --rv32
  scripts/ci/protocol_conformance.py --record   # (re)record golden responses
"""

from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import common  # noqa: E402
import qemu_uart  # noqa: E402
from run_uart_transport import parse_frames  # noqa: E402

FRAME_KIND_REQUEST = 1
FRAME_KIND_RESPONSE = 2


def parse_records(blob):
    records = []
    offset = 0
    while offset + 4 <= len(blob):
        length = int.from_bytes(blob[offset:offset + 4], "big")
        offset += 4
        records.append(blob[offset:offset + length])
        offset += length
    if offset != len(blob):
        raise SystemExit("FAIL: truncated response record file")
    return records


def encode_records(records):
    return b"".join(len(record).to_bytes(4, "big") + record
                    for record in records)


def canonical(entries, field):
    lines = []
    for entry in entries:
        value = entry.get(field, "")
        lines.append(f"{entry['name']}: {value}\n")
    return lines


def diff(expected, actual, label):
    expected_lines = [f"{entry['name']}: {entry['response']}\n"
                      for entry in expected]
    actual_lines = [f"{entry['name']}: {value}\n"
                    for entry, value in zip(expected, actual)]
    delta = list(difflib.unified_diff(
        expected_lines, actual_lines,
        fromfile=f"golden/{label}", tofile=f"replayed/{label}"))
    return "".join(delta)


def rv32_response(elf, request_hex, qemu, timeout):
    request = bytes.fromhex(request_hex)
    output, code = qemu_uart.exchange(qemu, elf, request, timeout=timeout)
    frames = [frame for frame in parse_frames(output)
              if frame["kind"] == FRAME_KIND_RESPONSE]
    return b"".join(frame["raw"] for frame in frames), code


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transcript", type=Path,
                        default=common.ROOT / "tests" / "conformance" /
                        "protocol_v1.json")
    parser.add_argument("--host-tool", type=Path,
                        default=common.ROOT / "build-pqfw" / "pqfw_host_transport")
    parser.add_argument("--elf", type=Path,
                        default=common.ROOT / "build-pqfw" / "rv32" /
                        "pqfw_firmware_rv32.elf")
    parser.add_argument("--qemu", default="qemu-system-riscv32")
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "protocol-conformance")
    parser.add_argument("--rv32", action="store_true",
                        help="also replay on the RV32 qemu UART transport")
    parser.add_argument("--record", action="store_true",
                        help="record host responses into the transcript")
    parser.add_argument("--self-test", action="store_true",
                        help="prove a changed transcript is detected")
    parser.add_argument("--timeout", type=int, default=180)
    args = parser.parse_args(argv)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    transcript = json.loads(args.transcript.read_text(encoding="utf-8"))
    entries = transcript["entries"]

    requests_blob = encode_records([bytes.fromhex(entry["request"])
                                    for entry in entries])
    requests_path = args.artifact_dir / "requests.bin"
    requests_path.write_bytes(requests_blob)
    responses_path = args.artifact_dir / "host-responses.bin"

    code, _ = common.run(
        [str(args.host_tool), str(requests_path), str(responses_path)],
        args.artifact_dir / "host-transport.log")
    if code != 0:
        print("FAIL: host transport tool failed")
        return 1
    host_records = parse_records(responses_path.read_bytes())

    if args.record:
        for entry, record in zip(entries, host_records):
            entry["response"] = record.hex()
        args.transcript.write_text(
            json.dumps(transcript, indent=2) + "\n", encoding="utf-8")
        print(f"recorded {len(entries)} responses into {args.transcript}")

    problems = []
    host_diffs = []
    for entry, record in zip(entries, host_records):
        if record.hex() != entry["response"]:
            host_diffs.append(entry["name"])
    if host_diffs:
        problems.append(diff(entries, [record.hex() for record in host_records],
                            "host_sim"))

    rv32_after = []
    rv32_diffs = []
    if args.rv32:
        if not args.elf.exists():
            print(f"FAIL: {args.elf} does not exist (build firmware-riscv32)")
            return 1
        for entry in entries:
            response, boot_code = rv32_response(
                args.elf, entry["request"], args.qemu, args.timeout)
            rv32_after.append(response.hex())
            print(f"rv32 {entry['name']}: exit {boot_code}, "
                  f"{len(response)} response bytes")
            if response.hex() != entry["response"]:
                rv32_diffs.append(entry["name"])
        if rv32_diffs:
            problems.append(diff(entries, rv32_after, "qemu_riscv32"))

    if args.self_test:
        mutated = [dict(entry) for entry in entries]
        mutated[0]["response"] = (
            ("00" if mutated[0]["response"][:2] != "00" else "01")
            + mutated[0]["response"][2:])
        if not diff(entries, [entry["response"] for entry in mutated],
                    "self-test"):
            problems.append("self-test: a changed transcript was NOT detected")

    evidence = {
        "transcript": str(args.transcript),
        "entries": len(entries),
        "host_diffs": host_diffs,
        "rv32_diffs": rv32_diffs,
        "rv32_replayed": args.rv32,
        "self_test": args.self_test,
        "passed": not problems,
    }
    common.write_json(args.artifact_dir / "protocol-conformance.json", evidence)

    lines = ["### Protocol conformance", "",
             f"- transcript: `{args.transcript.name}` ({len(entries)} entries)",
             f"- host replay: {'identical' if not host_diffs else 'DIFFERS'}",
             f"- RV32 replay: "
             + ("not run" if not args.rv32
                else ("identical" if not rv32_diffs else "DIFFERS")),
             f"- self-test of the comparator: "
             + ("run" if args.self_test else "not run")]
    common.append_summary("\n".join(lines) + "\n")

    for problem in problems:
        print(problem)
    print("protocol-conformance: " + ("PASS" if not problems else "FAIL"))
    return 0 if not problems else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
