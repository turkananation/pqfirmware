#!/usr/bin/env python3
"""Runs the PQCore C ABI measurement matrix and publishes it as a table.

`make -f Makefile.pqfw measure-pqcore` links the real libpqcore_ffi.a and runs
every operation the C ABI exposes (ML-DSA keygen/sign/verify, ML-KEM
keygen/encaps/decaps, SLH-DSA, SHA-256, SHA3-256, random bytes, LMS/HSS verify)
with a stack high-water and heap peak per operation. The harness already
prints one Markdown row per operation; this script keeps the rows that make
the capability table (algorithm, parameter set, operation, observed result,
output size, per-op stack), checks RESULT: PASS, and appends them to
$GITHUB_STEP_SUMMARY.

This is the visible "display signing" proof: every signature operation runs
and its output size and stack are recorded. Host simulation on a general
purpose OS only - not the device, not constant-time evidence, not a
certification claim.

Usage:
  scripts/ci/capability_demo.py
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

RESULT_RE = re.compile(r"^RESULT: (PASS|FAIL) \((\d+) failure\(s\)\)", re.M)


def split_row(line):
    return [cell.strip() for cell in line.strip().strip("|").split("|")]


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "capability-demo")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args(argv)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    code, output = common.run(
        ["make", "-f", "Makefile.pqfw", "measure-pqcore"],
        args.artifact_dir / "measure-pqcore.log",
        timeout=args.timeout,
    )

    result = RESULT_RE.search(output)
    rows = []
    for line in output.splitlines():
        if not line.startswith("| "):
            continue
        cells = split_row(line)
        # Algorithm | Parameter set | Operation | Service/ABI entry |
        # Command | Observed | Out bytes | Expected bytes |
        # Stack high-water (B) | Heap peak (B) | Heap net (B) | Notes
        if len(cells) < 12 or cells[0] in ("Algorithm", "---"):
            continue
        rows.append({
            "algorithm": cells[0],
            "parameter_set": cells[1],
            "operation": cells[2],
            "abi_entry": cells[3],
            "observed": cells[5],
            "out_bytes": cells[6],
            "stack_bytes": int(cells[8]),
            "heap_peak_bytes": int(cells[9]),
        })

    passed = code == 0 and result is not None and result.group(1) == "PASS"
    evidence = {
        "command": "make -f Makefile.pqfw measure-pqcore",
        "exit_code": code,
        "declared_result": result.group(0) if result else None,
        "rows": rows,
        "row_count": len(rows),
        "passed": passed,
    }
    common.write_json(args.artifact_dir / "capability-demo.json", evidence)

    lines = ["### Capability demo - PQCore C ABI matrix", ""]
    if result:
        lines.append(f"`{result.group(0)}` - {len(rows)} measured operations.")
    else:
        lines.append("No RESULT line was produced.")
    lines += [
        "",
        "| Algorithm | Parameter set | Operation | Result | Out bytes | Stack high-water (B) |",
        "| --- | --- | --- | --- | ---: | ---: |",
    ]
    for row in rows:
        lines.append(
            f"| {row['algorithm']} | {row['parameter_set']} | {row['operation']} | "
            f"{row['observed']} | {row['out_bytes']} | {row['stack_bytes']:,} |")
    lines += [
        "",
        "Host simulation only (x86-64, explicit 2 MiB mmap stack): these are "
        "not RV32/RV64 numbers and say nothing about timing, power or "
        "side channels.",
    ]
    common.append_summary("\n".join(lines) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
