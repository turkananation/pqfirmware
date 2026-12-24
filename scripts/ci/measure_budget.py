#!/usr/bin/env python3
"""Checks every measured stack against its platform budget and baseline.

Reads scripts/ci/stack_budget.json (declared budgets seeded from ADR 0008),
runs each platform's measure target, parses the per-operation stack high-water
from the real output and fails when:

  * an operation exceeds its platform's declared budget and is not a recorded
    over-budget operation (an operation is refused on device when over budget;
    ADR 0008 decision 5),
  * a recorded over-budget operation now fits (the table is stale),
  * an operation grows more than the declared growth limit (10%) against the
    recorded baseline,
  * an operation has no baseline at all (never accepted on an unmeasured
    assumption).

Baselines are written only by an explicit --update-baseline run (never in
CI), and only from measured output.

Usage:
  scripts/ci/measure_budget.py                    # check every platform
  scripts/ci/measure_budget.py --platform qemu_riscv32
  scripts/ci/measure_budget.py --update-baseline  # record the current run
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402

QEMU_OP_RE = re.compile(
    r"^stack op (.+): 0x([0-9A-Fa-f]+) bytes "
    r"(?:\(depth 0x[0-9A-Fa-f]+\)|status 0x[0-9A-Fa-f]+)$", re.M)
WHOLE_BOOT_RE = re.compile(
    r"^stack high-water: 0x([0-9A-Fa-f]+) of "
    r"(?:0x([0-9A-Fa-f]+)|(\d+)) bytes$", re.M)


def parse_host_table(output):
    measured = {}
    for line in output.splitlines():
        if not line.startswith("| "):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 12 or cells[0] in ("Algorithm", "---"):
            continue
        key = f"{cells[0]}/{cells[1]}/{cells[2]}"
        measured[key] = int(cells[8])
    return measured


def parse_qemu(output):
    measured = {}
    for name, value in QEMU_OP_RE.findall(output):
        # The same operation can be printed by the boot path and by the
        # measurement matrix; the high-water is the maximum, never the last.
        measured[name] = max(measured.get(name, 0), int(value, 16))
    whole = WHOLE_BOOT_RE.search(output)
    if whole:
        measured["whole-boot"] = int(whole.group(1), 16)
    return measured


def check_platform(name, spec, measured, growth_limit):
    budget = spec["declared_budget_bytes"]
    baseline = spec["baseline"]
    expected_over = set(spec.get("expected_over_budget", []))
    problems = []
    verdicts = []

    for op, value in sorted(measured.items()):
        verdict = "within budget"
        if spec.get("enforce_budget", True):
            if value > budget and op not in expected_over:
                problems.append(
                    f"{name}/{op}: {value} B exceeds the {budget} B budget")
                verdict = "OVER BUDGET (new)"
            elif value <= budget and op in expected_over:
                problems.append(
                    f"{name}/{op}: recorded over budget but now {value} B fits; "
                    "update the table")
                verdict = "stale over-budget entry"
            elif value > budget:
                verdict = "over budget (recorded, refused on device)"

        if op not in baseline:
            problems.append(f"{name}/{op}: no recorded baseline")
            verdict += "; no baseline"
        else:
            recorded = baseline[op]
            if value * 100 > recorded * (100 + growth_limit):
                problems.append(
                    f"{name}/{op}: {value} B is more than {growth_limit}% over "
                    f"the baseline {recorded} B")
                verdict += "; GROWTH"
            elif recorded and value * 100 < recorded * 90:
                verdict += f"; shrank vs {recorded} B"
        verdicts.append({
            "operation": op,
            "measured_bytes": value,
            "baseline_bytes": baseline.get(op),
            "verdict": verdict,
        })

    for op in sorted(set(baseline) - set(measured)):
        problems.append(f"{name}/{op}: baseline entry was not measured this run")

    return {
        "platform": name,
        "declared_budget_bytes": budget,
        "budget_source": spec["budget_source"],
        "enforce_budget": spec.get("enforce_budget", True),
        "measured_operations": len(measured),
        "over_budget": sorted(op for op, value in measured.items()
                              if value > budget),
        "worst_operation": (max(measured.items(), key=lambda item: item[1])
                            if measured else None),
        "verdicts": verdicts,
        "problems": problems,
        "passed": not problems,
    }


def render(results):
    lines = ["### Stack budget", "",
             "| Platform | Declared budget | Measured ops | Worst op | Over budget | Result |",
             "| --- | ---: | ---: | --- | ---: | --- |"]
    for result in results:
        worst = result["worst_operation"]
        worst_text = "-" if worst is None else f"{worst[0]} {worst[1]:,} B"
        lines.append(
            f"| `{result['platform']}` | {result['declared_budget_bytes']:,} B | "
            f"{result['measured_operations']} | {worst_text} | "
            f"{len(result['over_budget'])} | "
            f"{'PASS' if result['passed'] else 'FAIL'} |")
    lines.append("")
    lines.append("Declared budgets come from ADR 0008 (64 KiB floor). "
                 "Over-budget operations are refused on device; a new one or "
                 "a >10% growth fails the job.")
    return "\n".join(lines) + "\n"


def self_test(growth_limit):
    """Proves the parser and gate reject each failure class they claim to."""
    cases = [
        # (name, baseline, expected over-budget, measured, expected pass)
        ("within budget and baseline",
         {"small": 1000}, [], {"small": 1000}, True),
        ("new over-budget operation",
         {"small": 1000}, [], {"small": 1000, "new-over": 66000}, False),
        ("growth over the limit",
         {"small": 1000}, [], {"small": 1101}, False),
        ("exactly at the growth limit",
         {"small": 1000}, [], {"small": 1100}, True),
        ("recorded over-budget operation now fits",
         {"op": 70000}, ["op"], {"op": 1000}, False),
        ("recorded over-budget operation stays over",
         {"op": 70000}, ["op"], {"op": 71000}, True),
        ("operation without a baseline",
         {}, [], {"unmeasured": 10}, False),
        ("baseline operation not measured",
         {"small": 1000}, [], {}, False),
    ]
    failures = []
    for name, baseline, expected_over, measured, expected_pass in cases:
        spec = {
            "declared_budget_bytes": 65536,
            "budget_source": "self-test",
            "enforce_budget": True,
            "expected_over_budget": expected_over,
            "baseline": baseline,
        }
        result = check_platform("self-test", spec, measured, growth_limit)
        if result["passed"] != expected_pass:
            failures.append(f"{name}: expected pass={expected_pass}, "
                            f"got {result['passed']} ({result['problems']})")
    parser_cases = [
        ("stack high-water: 0x0000b624 of 0x00050000 bytes\n", 46628),
        ("stack high-water: 0x0000b624 of 327680 bytes\n", 46628),
        ("stack high-water: 0x0000b624 of 65536 bytes\n", 46628),
    ]
    for text, expected in parser_cases:
        parsed = parse_qemu(text)
        if parsed.get("whole-boot") != expected:
            failures.append(
                f"whole-boot parse {text.strip()!r}: expected {expected}, "
                f"got {parsed.get('whole-boot')}")
    if failures:
        for failure in failures:
            print(f"measure-budget self-test FAIL: {failure}")
        return 1
    print(f"measure-budget self-test: PASS ({len(cases)} gate cases, "
          f"{len(parser_cases)} parser cases)")
    return 0


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--table", type=Path,
                        default=common.ROOT / "scripts" / "ci" / "stack_budget.json")
    parser.add_argument("--platform", action="append", default=[])
    parser.add_argument("--artifact-dir", type=Path,
                        default=common.ROOT / "artifacts" / "measure-budget")
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args(argv)

    table = json.loads(args.table.read_text(encoding="utf-8"))
    if args.self_test:
        return self_test(table["growth_limit_percent"])

    platforms = table["platforms"]
    selected = args.platform or list(platforms)
    unknown = [name for name in selected if name not in platforms]
    if unknown:
        parser.error(f"unknown platform(s): {', '.join(unknown)}")
    if args.update_baseline and args.platform:
        print("measure-budget: updating only: " + ", ".join(args.platform))

    args.artifact_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for name in selected:
        spec = platforms[name]
        command = spec.get("measure_command")
        if not command:
            results.append({
                "platform": name,
                "declared_budget_bytes": spec["declared_budget_bytes"],
                "budget_source": spec["budget_source"],
                "enforce_budget": spec.get("enforce_budget", True),
                "measured_operations": 0,
                "over_budget": [],
                "worst_operation": None,
                "verdicts": [],
                "problems": [],
                "skipped": spec.get("note", "no measurement target"),
                "passed": True,
            })
            print(f"measure-budget: {name}: no measurement target, skipped")
            continue

        print(f"measure-budget: {name} -> {' '.join(command)}")
        code, output = common.run(command, args.artifact_dir / f"{name}.log",
                                  timeout=args.timeout)
        measured = (parse_host_table(output) if name == "host_sim"
                    else parse_qemu(output))
        if code != 0:
            results.append({
                "platform": name, "declared_budget_bytes":
                spec["declared_budget_bytes"], "budget_source":
                spec["budget_source"], "enforce_budget":
                spec.get("enforce_budget", True),
                "measured_operations": len(measured), "over_budget": [],
                "worst_operation": None, "verdicts": [],
                "problems": [f"measure target exited {code}"], "passed": False,
            })
            continue
        if not measured:
            results.append({
                "platform": name, "declared_budget_bytes":
                spec["declared_budget_bytes"], "budget_source":
                spec["budget_source"], "enforce_budget":
                spec.get("enforce_budget", True),
                "measured_operations": 0, "over_budget": [],
                "worst_operation": None, "verdicts": [],
                "problems": ["no stack rows parsed from the output"],
                "passed": False,
            })
            continue

        if args.update_baseline:
            spec["baseline"] = dict(sorted(measured.items()))
            if spec.get("enforce_budget", True):
                spec["expected_over_budget"] = sorted(
                    op for op, value in measured.items()
                    if value > spec["declared_budget_bytes"])
            spec["baseline_meta"] = {
                "generated_at": datetime.datetime.now(
                    datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "command": " ".join(command),
                "operations": len(measured),
            }

        result = check_platform(name, spec, measured,
                                table["growth_limit_percent"])
        results.append(result)
        print(f"measure-budget: {name}: "
              f"{'PASS' if result['passed'] else 'FAIL'} "
              f"({len(measured)} operations)")
        for problem in result["problems"]:
            print(f"  {problem}")

    if args.update_baseline:
        common.write_json(args.table, table)
        print(f"measure-budget: baseline written to {args.table}")

    common.write_json(args.artifact_dir / "measure-budget.json", {
        "growth_limit_percent": table["growth_limit_percent"],
        "updated_baseline": args.update_baseline,
        "platforms": results,
        "passed": all(result["passed"] for result in results),
    })
    common.append_summary(render(results))
    return 0 if all(result["passed"] for result in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
