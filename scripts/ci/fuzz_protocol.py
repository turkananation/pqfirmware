#!/usr/bin/env python3
"""Builds and runs the protocol fuzzer with a checked corpus.

The target (tools/fuzz/fuzz_frame_stream.cpp) drives the UART frame stream
decoder and frame codec with arbitrary bytes under libFuzzer + ASan + UBSan.
Before fuzzing, every corpus seed must be a real accepted frame - a corpus of
garbage would silently fuzz nothing deep. Then the fuzzer runs for a bounded
number of runs (CI) or a bounded time (nightly).

Usage:
  scripts/ci/fuzz_protocol.py --runs 20000
  scripts/ci/fuzz_protocol.py --max-total-time 300     # nightly
"""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import common  # noqa: E402
from run_uart_transport import parse_frames  # noqa: E402


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus", type=Path,
                        default=common.ROOT / "tests" / "conformance" / "corpus")
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "fuzz-protocol")
    parser.add_argument("--runs", type=int, default=20000)
    parser.add_argument("--max-total-time", type=int, default=0)
    parser.add_argument("--max-len", type=int, default=512)
    parser.add_argument("--clang", default="clang++")
    args = parser.parse_args(argv)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    binary = common.ROOT / "build-pqfw" / "fuzz_frame_stream"
    binary.parent.mkdir(parents=True, exist_ok=True)
    # Clang may pick a GCC installation whose libstdc++ headers are not
    # installed; point it at the g++ that is actually present.
    try:
        libgcc = subprocess.check_output(
            ["g++", "-print-libgcc-file-name"], text=True).strip()
        gcc_dir = str(Path(libgcc).parent)
    except (OSError, subprocess.CalledProcessError):
        gcc_dir = None
    build_command = [
        args.clang, "-std=c++17", "-O1", "-g", "-Iinclude",
        "-fsanitize=fuzzer,address,undefined", "-fno-sanitize-recover=all",
    ]
    if gcc_dir:
        build_command.append(f"--gcc-install-dir={gcc_dir}")
    build_command += [
        "src/protocol/frame_stream.cpp", "src/protocol/frame_codec.cpp",
        "tools/fuzz/fuzz_frame_stream.cpp", "-o", str(binary),
    ]
    code, _ = common.run(build_command, args.artifact_dir / "build.log")
    if code != 0:
        print("FAIL: fuzz target build failed")
        return 1

    seeds = sorted(path for path in args.corpus.glob("*") if path.is_file())
    bad_seeds = []
    for seed in seeds:
        if not parse_frames(seed.read_bytes()):
            bad_seeds.append(seed.name)
    corpus_ok = bool(seeds) and not bad_seeds
    for seed in seeds:
        print(f"corpus seed {seed.name}: "
              f"{'valid frame' if seed.name not in bad_seeds else 'NOT a frame'}")
    if not corpus_ok:
        print("FAIL: corpus check failed (empty corpus or an invalid seed)")
        return 1

    command = [str(binary), str(args.corpus), f"-max_len={args.max_len}",
               "-error_exitcode=1"]
    if args.max_total_time:
        command.append(f"-max_total_time={args.max_total_time}")
    else:
        command.append(f"-runs={args.runs}")
    code, output = common.run(command, args.artifact_dir / "fuzz.log",
                              timeout=args.max_total_time + 300
                              if args.max_total_time else 1800)
    passed = code == 0 and "ERROR" not in output
    common.write_json(args.artifact_dir / "fuzz-protocol.json", {
        "build_command": " ".join(build_command),
        "corpus_seeds": len(seeds),
        "corpus_ok": corpus_ok,
        "run_command": " ".join(command),
        "exit_code": code,
        "passed": passed,
    })
    lines = ["### Protocol fuzzing", "",
             f"- corpus seeds: {len(seeds)} (all valid frames: {corpus_ok})",
             f"- run: `{' '.join(command)}`",
             f"- result: {'PASS' if passed else 'FAIL'}"]
    common.append_summary("\n".join(lines) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
