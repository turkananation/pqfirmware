#!/usr/bin/env python3
"""Boots every platform and asserts the exact recorded outcome.

For each platform in scripts/ci/boot_matrix.json this runs the real make
target, keeps the full console log, and:

  * requires exit code 0,
  * requires every listed boot line to appear verbatim,
  * forbids every listed failure pattern,
  * parses the stack high-water and budget when the platform prints one,
    requiring the declared budget to match the platform row in
    config/stack_budgets.txt (via the manifest checked by
    scripts/gen_stack_budget.py --check) and failing if the high-water
    exceeds it,
  * resolves the signature-algorithm x case matrix: a cell is either backed by
    an asserted line or recorded as not applicable with its reason (and where
    the case is covered instead).

Emulation only: qemu is not the PQForge device and the host process is not a
CPU. The artifacts (one log and one JSON per platform) are the evidence.

Usage:
  scripts/ci/boot_matrix.py --platform qemu_riscv32
  scripts/ci/boot_matrix.py --all --artifact-dir artifacts/boot-matrix
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

STACK_RE = re.compile(
    r"stack high-water:\s*0x([0-9A-Fa-f]+)\s+of\s+"
    r"(?:0x([0-9A-Fa-f]+)|(\d+))\s+bytes")


def evaluate(platform, spec, log, code, budget):
    failures = []
    if code != 0:
        failures.append(f"target exited {code}, expected 0")

    lines = log.splitlines()
    for required in spec.get("required_lines", []):
        if required not in lines:
            failures.append(f"missing boot line: {required!r}")
    for pattern in spec.get("forbidden_patterns", []):
        if pattern in log:
            failures.append(f"forbidden pattern present: {pattern!r}")

    stack = None
    if spec.get("stack_high_water"):
        match = STACK_RE.search(log)
        if match is None:
            failures.append(
                "no 'stack high-water: 0x.. of 0x.. or decimal bytes' line")
        else:
            stack = int(match.group(1), 16)
            declared = (int(match.group(2), 16)
                        if match.group(2) is not None
                        else int(match.group(3)))
            if declared != budget:
                failures.append(
                    f"image reports a {declared}-byte budget, expected {budget}")
            if stack > budget:
                failures.append(f"stack high-water {stack} exceeds {budget}")

    matrix = {}
    for algorithm, cases in spec["signature_matrix"].items():
        matrix[algorithm] = {}
        for case, cell in cases.items():
            if "line" in cell:
                ok = cell["line"] in lines
                matrix[algorithm][case] = {
                    "outcome": "asserted",
                    "expectation": cell["line"],
                    "passed": ok,
                }
                if not ok:
                    failures.append(
                        f"{algorithm}/{case}: missing {cell['line']!r}")
            elif "not_applicable" in cell:
                matrix[algorithm][case] = {
                    "outcome": "not-applicable",
                    "reason": cell["not_applicable"],
                    "passed": True,
                }
            else:
                matrix[algorithm][case] = {"outcome": "invalid", "passed": False}
                failures.append(f"{algorithm}/{case}: invalid manifest cell")

    return {
        "platform": platform,
        "target": spec["target"],
        "machine": spec["machine"],
        "console": spec.get("console", True),
        "exit_code": code,
        "stack_high_water_bytes": stack,
        "budget_bytes": budget,
        "headroom_bytes": (budget - stack) if stack is not None else None,
        "matrix": matrix,
        "passed": not failures,
        "failures": failures,
    }


def render(results):
    rows = ["### Boot matrix", "",
            "| Platform | Target | Exit | Stack high-water | Budget | Result |",
            "| --- | --- | ---: | ---: | ---: | --- |"]
    for result in results:
        stack = ("-" if result["stack_high_water_bytes"] is None
                 else f"{result['stack_high_water_bytes']:,} B")
        rows.append(
            f"| `{result['platform']}` | `{result['target']}` | "
            f"{result['exit_code']} | {stack} | {result['budget_bytes']:,} B | "
            f"{'PASS' if result['passed'] else 'FAIL'} |")
    rows.append("")
    rows.append("Signature matrix (asserted = a boot line proves it; "
                "n/a = not exercised by that boot, reason recorded):")
    rows.append("")
    rows.append("| Platform | Algorithm | Case | Outcome |")
    rows.append("| --- | --- | --- | --- |")
    for result in results:
        for algorithm, cases in result["matrix"].items():
            for case, cell in cases.items():
                if cell["outcome"] == "asserted":
                    detail = f"asserted: `{cell['expectation']}`"
                elif cell["outcome"] == "not-applicable":
                    detail = f"n/a: {cell['reason']}"
                else:
                    detail = "invalid manifest cell"
                rows.append(
                    f"| `{result['platform']}` | {algorithm} | {case} | {detail} |")
    return "\n".join(rows) + "\n"


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path,
                        default=common.ROOT / "scripts" / "ci" / "boot_matrix.json")
    parser.add_argument("--platform", action="append", default=[])
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "boot-matrix")
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    platforms = manifest["platforms"]
    selected = list(platforms) if (args.all or not args.platform) else args.platform
    unknown = [name for name in selected if name not in platforms]
    if unknown:
        parser.error(f"unknown platform(s): {', '.join(unknown)}")

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for name in selected:
        spec = platforms[name]
        if "budget_bytes" not in spec:
            parser.error(f"platform {name} has no budget_bytes in the manifest")
        print(f"boot-matrix: {name} -> make -f Makefile.pqfw {spec['target']}")
        code, log = common.run(
            ["make", "-f", "Makefile.pqfw", spec["target"]],
            args.artifact_dir / f"{name}.log",
            timeout=args.timeout,
        )
        result = evaluate(name, spec, log, code, spec["budget_bytes"])
        common.write_json(args.artifact_dir / f"{name}.json", result)
        results.append(result)
        print(f"boot-matrix: {name}: {'PASS' if result['passed'] else 'FAIL'}")
        for failure in result["failures"]:
            print(f"  {failure}")

    common.append_summary(render(results))
    return 0 if all(result["passed"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
