#!/usr/bin/env python3
"""MISRA-oriented static-analysis baseline.

NO MISRA COMPLIANCE CLAIM. clang-tidy and cppcheck do not implement MISRA
C++:2023. This script runs them as shift-left pre-gates and records what they
find. A compliance claim requires a qualified commercial checker (PC-lint
Plus, Coverity, LDRA, Polyspace or equivalent), a rule configuration, and
approved deviation records under MISRA Compliance:2020 -- none of which exist
here (see docs/misra.md and docs/MISRA_BASELINE.md).

Exit codes:
    0  cppcheck ran (findings are recorded, not a gate)
    2  no analysis tool is available, so no baseline could be established
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SOURCE_DIRS = [
    "src/core",
    "src/crypto",
    "src/fips",
    "src/protocol",
    "src/boot",
    "src/fault",
    "bsp/sim_host",
]
HEADER_DIRS = ["include/pqfw"]

BANNER = """\
NO MISRA COMPLIANCE CLAIM: clang-tidy and cppcheck do not implement MISRA
C++:2023. This is a shift-left baseline only; a qualified commercial checker
and MISRA Compliance:2020 deviation records are required (roadmap P5)."""


def existing_dirs() -> list[Path]:
    return [ROOT / name for name in SOURCE_DIRS if (ROOT / name).exists()]


def run_cppcheck() -> list[str] | None:
    if shutil.which("cppcheck") is None:
        return None
    command = [
        "cppcheck",
        "--enable=warning,performance,portability",
        "--std=c++17",
        "--inline-suppr",
        "--suppress=missingIncludeSystem",
        "--quiet",
        "-I",
        str(ROOT / "include"),
    ]
    command.extend(str(directory) for directory in existing_dirs())
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True, check=False
    )
    output = result.stdout + result.stderr
    findings = [
        line
        for line in output.splitlines()
        if re.search(r": (error|warning|performance|portability|style): ", line)
    ]
    return findings


def find_compile_database() -> Path | None:
    for candidate in ("build-pqfw-cmake", "build-pqfw", "build-cmake", "build"):
        path = ROOT / candidate / "compile_commands.json"
        if path.exists():
            return path
    return None


def run_clang_tidy(database: Path, limit: int) -> list[str] | None:
    if shutil.which("clang-tidy") is None:
        return None
    files: list[str] = []
    for directory in existing_dirs():
        files.extend(sorted(str(path) for path in directory.glob("*.cpp")))
    files = files[:limit]
    if not files:
        return []
    extra_args: list[str] = []
    # Clang can pick a newer GCC installation directory than the one whose
    # libstdc++ headers are installed (for example gcc-14 directory with only
    # libstdc++-13 headers). Point it at the matching installation when found.
    gcc_root = Path("/usr/lib/gcc/x86_64-linux-gnu")
    if gcc_root.is_dir():
        for candidate in sorted(gcc_root.iterdir(), reverse=True):
            if (Path("/usr/include/c++") / candidate.name).is_dir():
                extra_args = [
                    "--extra-arg-before=--gcc-install-dir=" + str(candidate)
                ]
                break
    command = [
        "clang-tidy",
        "-p",
        str(database.parent),
        "--quiet",
        *extra_args,
        *files,
    ]
    try:
        result = subprocess.run(
            command, cwd=ROOT, capture_output=True, text=True, check=False, timeout=900
        )
    except subprocess.TimeoutExpired:
        return ["clang-tidy: timed out after 900 seconds"]
    output = result.stdout + result.stderr
    return [line for line in output.splitlines() if "warning:" in line or "error:" in line]


def tool_version(name: str) -> str:
    if shutil.which(name) is None:
        return "not installed"
    result = subprocess.run([name, "--version"], capture_output=True, text=True, check=False)
    first = (result.stdout or result.stderr).splitlines()
    return first[0].strip() if first else "unknown"


def write_baseline(cppcheck_findings: list[str], tidy_findings: list[str] | None) -> None:
    path = ROOT / "docs" / "MISRA_BASELINE.md"
    lines = [
        "# MISRA-oriented baseline (generated)",
        "",
        "Status: **NO MISRA COMPLIANCE CLAIM.** clang-tidy and cppcheck do not",
        "implement MISRA C++:2023. This records a shift-left baseline only.",
        "",
        f"- cppcheck: {tool_version('cppcheck')}",
        f"- clang-tidy: {tool_version('clang-tidy')}",
        f"- cppcheck findings: {len(cppcheck_findings)}",
    ]
    if tidy_findings is None:
        lines.append("- clang-tidy findings: not run (no compilation database or tool)")
    else:
        lines.append(f"- clang-tidy findings: {len(tidy_findings)}")
    lines.extend(
        [
            "",
            "A compliance claim additionally requires a qualified commercial",
            "checker, its exact configuration, a per-rule report, and approved",
            "deviation records (MISRA Compliance:2020).",
            "",
        ]
    )
    path.write_text("\n".join(lines), encoding="utf-8")
    print(f"check_misra_baseline: wrote {path.relative_to(ROOT)}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true",
                        help="write docs/MISRA_BASELINE.md")
    parser.add_argument("--tidy-limit", type=int, default=40,
                        help="maximum translation units passed to clang-tidy")
    args = parser.parse_args(argv)

    print(BANNER)

    cppcheck_findings = run_cppcheck()
    if cppcheck_findings is None:
        print("check_misra_baseline: FAIL (cppcheck is not installed; no baseline)")
        return 2

    database = find_compile_database()
    tidy_findings: list[str] | None = None
    if database is not None:
        tidy_findings = run_clang_tidy(database, args.tidy_limit)
        if tidy_findings is None:
            print("check_misra_baseline: clang-tidy not installed, skipped")
        else:
            print(f"check_misra_baseline: clang-tidy {len(tidy_findings)} finding(s) "
                  f"from {database.relative_to(ROOT)}")
    else:
        print("check_misra_baseline: no compile_commands.json, clang-tidy skipped")

    for finding in cppcheck_findings[:50]:
        print(f"  cppcheck: {finding}")
    print(f"check_misra_baseline: cppcheck {len(cppcheck_findings)} finding(s)")

    if args.write:
        write_baseline(cppcheck_findings, tidy_findings)

    print("check_misra_baseline: BASELINE RECORDED (not a compliance result)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
