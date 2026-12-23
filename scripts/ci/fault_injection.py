#!/usr/bin/env python3
"""Runs the fault-injection and power-loss gates.

Two real targets from tools/fault_injection/fault_injection.mk:

  * fault-injection       - plain build of the fault-injection, CFI,
                             handoff-crash-point and NVM power-loss matrices,
  * fault-injection-asan  - the same matrices under ASan + UBSan with
                             UBSan halting on the first error.

The script records both logs, parses the check/failure counts and fails on a
missing RESULT or any failure.

Usage:
  scripts/ci/fault_injection.py
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

COUNT_RE = re.compile(
    r"pqfw fault-injection \+ power-loss:\s*(\d+) checks,\s*(\d+) failures")


def run_target(target, artifact_dir, timeout):
    code, output = common.run(
        ["make", "-f", "Makefile.pqfw", "-f",
         "tools/fault_injection/fault_injection.mk", target],
        artifact_dir / f"{target}.log",
        timeout=timeout,
    )
    counts = COUNT_RE.search(output)
    return {
        "target": target,
        "exit_code": code,
        "checks": int(counts.group(1)) if counts else None,
        "failures": int(counts.group(2)) if counts else None,
        "passed": (code == 0 and counts is not None
                   and int(counts.group(2)) == 0),
    }


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "fault-injection")
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args(argv)

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    results = [run_target("fault-injection", args.artifact_dir, args.timeout),
               run_target("fault-injection-asan", args.artifact_dir,
                          args.timeout)]
    common.write_json(args.artifact_dir / "fault-injection.json",
                      {"targets": results,
                       "passed": all(result["passed"] for result in results)})

    lines = ["### Fault injection and power loss", "",
             "| Target | Checks | Failures | Result |",
             "| --- | ---: | ---: | --- |"]
    for result in results:
        lines.append(
            f"| `{result['target']}` | {result['checks'] if result['checks'] is not None else '-'} "
            f"| {result['failures'] if result['failures'] is not None else '-'} "
            f"| {'PASS' if result['passed'] else 'FAIL'} |")
    lines.append("")
    lines.append("Deterministic injected fault points, not real power cuts or "
                 "laser faults; see docs/RTL_COSIM_AND_ACCELERATION.md item 12.")
    common.append_summary("\n".join(lines) + "\n")
    return 0 if all(result["passed"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
