#!/usr/bin/env python3
"""End-to-end attestation: capture a real quote from the RV32 boot, verify it
independently, and cross-check the measurement against the built ELF.

Steps:
  1. Build the RV32 image (incremental make target).
  2. Boot it with a fixed 32-byte nonce over the UART socket transport and
     capture the response frame.
  3. Decode the quote body and check the policy fields (version, SVN, stage
     count, algorithm, nonce echo).
  4. Verify the LMS signature over the 80-byte quote body through PQCore's C
     ABI in a separate verifier process (tools/attest/verify_quote.cpp), with
     the public key derived from the same public test seed by
     tools/attest/quote_fixtures.cpp. The shim is a firmware staticlib, so the
     fixture is cross-compiled for riscv64 Linux and run under qemu-riscv64 -
     not by the firmware that signed it.
  5. Cross-check the measurement digest: locate the embedded signed image in
     the built ELF, recompute SHA3-256(SHA3-256(image)) and compare it with the
     quote's measurement field. The ELF SHA-256 is recorded alongside.

A mismatch in any step fails the run. Emulation only: qemu is not the device,
and the LMS key is public test data.

Usage:
  scripts/ci/attestation_e2e.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import common  # noqa: E402
import qemu_uart  # noqa: E402
from run_uart_transport import (  # noqa: E402
    CMD_ATTEST_QUOTE, FRAME_KIND_REQUEST, build_frame, parse_frames)

QUOTE_BODY_BYTES = 80
NONCE = bytes(range(32))
EXPECTED_SVN = 3  # kRv32LmsSignedImageSvn, the SVN the RV32 boot passes in


def build(commands, artifact_dir):
    for name, command in commands:
        code, _ = common.run(command, artifact_dir / f"{name}.log")
        if code != 0:
            raise SystemExit(f"FAIL: build step {name} exited {code}")


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--elf", type=Path,
                        default=common.ROOT / "build-pqfw" / "rv32" /
                        "pqfw_firmware_rv32.elf")
    parser.add_argument("--qemu", default="qemu-system-riscv32")
    parser.add_argument("--qemu-user", default="qemu-riscv64")
    parser.add_argument("--riscv64-sysroot", default="/usr/riscv64-linux-gnu")
    parser.add_argument("--pqcore", type=Path,
                        default=common.ROOT.parent / "pqcore")
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "attestation-e2e")
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args(argv)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    build_dir = common.ROOT / "build-pqfw"
    shim_lib = (build_dir / "rv64" / "cargo" /
                "riscv64gc-unknown-linux-gnu" / "release" /
                "libpqcore_rv32_shim.a")

    build([
        ("make-firmware-riscv32",
         ["make", "-f", "Makefile.pqfw", "firmware-riscv32"]),
        # The fixture derives the transport key with the same shim code the
        # RV32 image uses. The shim is a firmware staticlib, so the fixture is
        # cross-compiled for riscv64 Linux and run under qemu-riscv64; the RV64
        # image target builds that shim library (it is also a real boot target).
        ("make-firmware-riscv64",
         ["make", "-f", "Makefile.pqfw", "firmware-riscv64"]),
    ], args.artifact_dir)
    if not shim_lib.exists():
        raise SystemExit(f"FAIL: expected shim library not built: {shim_lib}")

    fixtures = build_dir / "quote_fixtures_rv64"
    build([
        ("build-quote-fixtures",
         ["riscv64-linux-gnu-g++", "-std=c++17", "-O2", "-Iinclude", "-Ibsp",
          "-DPQFW_HAVE_PQCORE_SHIM", "-DPQFW_HOST_SHIM_STUBS",
          "tools/attest/quote_fixtures.cpp",
          "bsp/qemu_riscv32/lms_test_signer.cpp",
          str(shim_lib), "-static", "-lpthread", "-ldl", "-lm", "-o",
          str(fixtures)]),
    ], args.artifact_dir)
    code, fixture_output = common.run(
        [args.qemu_user, "-L", args.riscv64_sysroot, str(fixtures)],
        args.artifact_dir / "quote-fixtures.log")
    if code != 0:
        raise SystemExit("FAIL: quote_fixtures failed")
    fixture = {}
    for line in fixture_output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            fixture[key] = value
    image = bytes.fromhex(fixture["lms_signed_image"])
    public_key = bytes.fromhex(fixture["lms_test_public_key"])

    verifier = build_dir / "verify_quote"
    build([
        ("build-verify-quote",
         ["g++", "-std=c++17", "-O2", "-Iinclude",
          f"-I{args.pqcore / 'include'}",
          "tools/attest/verify_quote.cpp",
          str(args.pqcore / "target" / "release" / "libpqcore_ffi.a"),
          "-lpthread", "-ldl", "-lm", "-o", str(verifier)]),
    ], args.artifact_dir)

    request = build_frame(
        FRAME_KIND_REQUEST, 7,
        struct.pack(">H", CMD_ATTEST_QUOTE) + NONCE)
    raw, boot_code = qemu_uart.exchange(args.qemu, str(args.elf), request,
                                       timeout=args.timeout)
    (args.artifact_dir / "uart-capture.bin").write_bytes(raw)
    frames = [frame for frame in parse_frames(raw)
              if frame["kind"] == 2 and frame["sequence"] == 7]
    if boot_code != 0 or not frames:
        raise SystemExit(
            f"FAIL: no quote response (qemu exit {boot_code}, "
            f"{len(frames)} matching frames)")
    payload = frames[0]["payload"]
    if len(payload) <= QUOTE_BODY_BYTES:
        raise SystemExit(f"FAIL: quote payload too short ({len(payload)} B)")
    quote = payload[:QUOTE_BODY_BYTES]
    signature = payload[QUOTE_BODY_BYTES:]
    (args.artifact_dir / "quote.bin").write_bytes(payload)

    version, svn, stages, algorithm = struct.unpack(">IIII", quote[:16])
    nonce = quote[16:48]
    measurement = quote[48:80]
    fields = {
        "version_is_1": version == 1,
        "svn_matches_boot": svn == EXPECTED_SVN,
        "stage_count_nonzero": stages >= 1,
        "algorithm_is_lms": algorithm == 3,
        "nonce_echoed": nonce == NONCE,
        "signature_is_1292_bytes": len(signature) == 1292,
    }

    key_path = args.artifact_dir / "lms-public-key.hex"
    key_path.write_text(public_key.hex() + "\n", encoding="utf-8")
    verify_code, verify_output = common.run(
        [str(verifier), "--public-key", str(key_path),
         "--quote", str(args.artifact_dir / "quote.bin")],
        args.artifact_dir / "verify-quote.log")

    elf_bytes = args.elf.read_bytes()
    elf_digest = hashlib.sha256(elf_bytes).hexdigest()
    embedded = elf_bytes.find(image)
    measurement_checks = {
        "embedded_image_found_in_elf": embedded >= 0,
        "elf_sha256": elf_digest,
        "embedded_image_offset": embedded,
    }
    if embedded >= 0:
        extracted = elf_bytes[embedded:embedded + len(image)]
        expected = hashlib.sha3_256(
            hashlib.sha3_256(extracted).digest()).digest()
        measurement_checks["measurement_matches_elf_image"] = (
            expected == measurement)
        measurement_checks["measurement"] = measurement.hex()
        measurement_checks["expected_from_elf"] = expected.hex()

    passed = (all(fields.values()) and verify_code == 0
              and measurement_checks.get("measurement_matches_elf_image", False))
    evidence = {
        "elf": str(args.elf),
        "quote_fields": fields,
        "signature_verified": verify_code == 0,
        "verifier_output": verify_output.strip(),
        "measurement": measurement_checks,
        "passed": passed,
    }
    common.write_json(args.artifact_dir / "attestation-e2e.json", evidence)

    lines = ["### Attestation end-to-end", "",
             "| Check | Result |", "| --- | --- |"]
    for name, ok in fields.items():
        lines.append(f"| quote field `{name}` | {'PASS' if ok else 'FAIL'} |")
    lines.append(f"| independent LMS verify (pqcore C ABI) | "
                 f"{'PASS' if verify_code == 0 else 'FAIL'} |")
    lines.append(f"| embedded image found in ELF | "
                 f"{'PASS' if embedded >= 0 else 'FAIL'} |")
    lines.append(f"| measurement matches ELF-extracted image | "
                 f"{'PASS' if measurement_checks.get('measurement_matches_elf_image') else 'FAIL'} |")
    lines.append(f"| measured ELF SHA-256 | `{elf_digest}` |")
    common.append_summary("\n".join(lines) + "\n")

    for name, ok in fields.items():
        print(f"quote field {name}: {'PASS' if ok else 'FAIL'}")
    print(verify_output.strip())
    print(json.dumps(measurement_checks, indent=2))
    print("attestation-e2e: " + ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
