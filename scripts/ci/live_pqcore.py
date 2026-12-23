#!/usr/bin/env python3
"""Runs the live-PQCore suite and publishes its check count.

`make -f Makefile.pqfw test-pqcore` builds the layered host suite against the
real ../pqcore C ABI (libpqcore_ffi.a) and runs it. This script records the
full output, parses the suite's check/failure counts and appends them to
$GITHUB_STEP_SUMMARY. It fails on a missing summary line or any failure - a
red live-PQCore suite is never reported as a pass.

Usage:
  scripts/ci/live_pqcore.py
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

COUNT_RE = re.compile(
    r"pqfw layered host tests:\s*(\d+) checks,\s*(\d+) failures")
RESULT_RE = re.compile(r"^RESULT: (PASS|FAIL)$", re.M)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "live-pqcore")
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args(argv)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    code, output = common.run(
        ["make", "-f", "Makefile.pqfw", "test-pqcore"],
        args.artifact_dir / "test-pqcore.log",
        timeout=args.timeout,
    )

    counts = COUNT_RE.search(output)
    result = RESULT_RE.search(output)
    checks = int(counts.group(1)) if counts else None
    failures = int(counts.group(2)) if counts else None
    passed = (code == 0 and counts is not None and failures == 0
              and result is not None and result.group(1) == "PASS")

    common.write_json(args.artifact_dir / "live-pqcore.json", {
        "command": "make -f Makefile.pqfw test-pqcore",
        "exit_code": code,
        "checks": checks,
        "failures": failures,
        "declared_result": result.group(0) if result else None,
        "passed": passed,
    })

    lines = ["### Live PQCore suite", ""]
    if counts:
        lines.append(f"- checks: **{checks}**")
        lines.append(f"- failures: **{failures}**")
    else:
        lines.append("- no check-count line was produced")
    lines.append(f"- make exit code: {code}")
    lines.append(f"- result: {'PASS' if passed else 'FAIL'}")
    common.append_summary("\n".join(lines) + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
