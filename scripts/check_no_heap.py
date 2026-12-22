#!/usr/bin/env python3
"""Heap prohibition gate.

Two complementary checks:

1. ELF: no heap sections and no heap symbols (malloc/calloc/realloc/free,
   _sbrk, operator new/delete) in the linked firmware image.
2. Sources: the layered firmware tree may not include <memory>/<new> or call
   the heap allocator directly. Host tests are excluded: they are not
   firmware.

Usage:
    check_no_heap.py [ELF ...] [linker-script.ld ...]

With no ELF argument the default build-pqfw/pqfw_firmware_sim.elf is checked
when present.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FORBIDDEN_SYMBOL_RE = re.compile(
    r"^(malloc|calloc|realloc|free|_malloc_r|_free_r|_sbrk|_sbrk_r|"
    r"aligned_alloc|posix_memalign|_Znwm|_Znam|_ZdlPv|_ZdaPv|"
    r"_Znwj|_Znaj|_ZdlPvm|_ZdaPvm)$"
)

HEAP_SECTION_RE = re.compile(r"\.(heap|malloc)(\.|$)")

SOURCE_DIRS = [
    "include/pqfw",
    "src/core",
    "src/crypto",
    "src/fips",
    "src/protocol",
    "src/boot",
    "src/fault",
    "src/app",
    "bsp",
]

FORBIDDEN_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*<(memory|new)>', re.MULTILINE)
FORBIDDEN_CALL_RE = re.compile(r"\b(malloc|calloc|realloc|free)\s*\(")
FORBIDDEN_NEW_RE = re.compile(r"\bnew\s+[A-Za-z_(]")


def check_elf(path: Path) -> list[str]:
    problems: list[str] = []
    sections = subprocess.run(
        ["readelf", "-SW", str(path)], capture_output=True, text=True, check=False
    )
    if sections.returncode != 0:
        return [f"{path}: readelf failed: {sections.stderr.strip()}"]
    for line in sections.stdout.splitlines():
        match = re.search(r"\]\s+(\S+)", line)
        if match and HEAP_SECTION_RE.search(match.group(1)):
            problems.append(f"{path}: heap section {match.group(1)} present")

    symbols = subprocess.run(
        ["nm", "-a", str(path)], capture_output=True, text=True, check=False
    )
    if symbols.returncode != 0:
        return problems + [f"{path}: nm failed: {symbols.stderr.strip()}"]
    for line in symbols.stdout.splitlines():
        fields = line.split()
        if not fields:
            continue
        name = fields[-1]
        if FORBIDDEN_SYMBOL_RE.match(name):
            problems.append(f"{path}: heap symbol {name} present")
    return problems


def check_linker_script(path: Path) -> list[str]:
    problems: list[str] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    if "/DISCARD/" not in text or "(.heap*)" not in text:
        problems.append(f"{path}: missing heap DISCARD trap")
    if "ASSERT(!DEFINED(malloc)" not in text:
        problems.append(f"{path}: missing ASSERT(!DEFINED(malloc)) trap")
    return problems


def check_sources() -> list[str]:
    problems: list[str] = []
    files: list[Path] = []
    for directory in SOURCE_DIRS:
        base = ROOT / directory
        if not base.exists():
            continue
        files.extend(sorted(base.rglob("*.hpp")))
        files.extend(sorted(base.rglob("*.cpp")))
    for path in files:
        text = path.read_text(encoding="utf-8", errors="replace")
        # Strip line comments so documentation mentions do not trip the gate.
        stripped = re.sub(r"//[^\n]*", "", text)
        stripped = re.sub(r"/\*.*?\*/", "", stripped, flags=re.DOTALL)
        for match in FORBIDDEN_INCLUDE_RE.finditer(stripped):
            line = stripped.count("\n", 0, match.start()) + 1
            problems.append(f"{path.relative_to(ROOT)}:{line}: forbidden include <{match.group(1)}>")
        for match in FORBIDDEN_CALL_RE.finditer(stripped):
            line = stripped.count("\n", 0, match.start()) + 1
            problems.append(f"{path.relative_to(ROOT)}:{line}: forbidden heap call {match.group(1)}")
        for match in FORBIDDEN_NEW_RE.finditer(stripped):
            line = stripped.count("\n", 0, match.start()) + 1
            problems.append(f"{path.relative_to(ROOT)}:{line}: forbidden new expression")
    return problems


def main(argv: list[str]) -> int:
    elves = [Path(arg) for arg in argv if not arg.endswith(".ld")]
    scripts = [Path(arg) for arg in argv if arg.endswith(".ld")]
    if not elves:
        default = ROOT / "build-pqfw" / "pqfw_firmware_sim.elf"
        if default.exists():
            elves = [default]
    if not scripts:
        default_script = ROOT / "linker" / "host_sim.ld"
        if default_script.exists():
            scripts = [default_script]

    problems: list[str] = []
    if not elves:
        problems.append("no firmware ELF supplied or found (build the firmware target first)")
    for elf in elves:
        if not elf.exists():
            problems.append(f"{elf}: missing")
            continue
        problems.extend(check_elf(elf))
    for script in scripts:
        problems.extend(check_linker_script(script))
    problems.extend(check_sources())

    for problem in problems:
        print(f"HEAP GATE: {problem}")
    if problems:
        print(f"check_no_heap: FAIL ({len(problems)} problem(s))")
        return 1
    print(f"check_no_heap: PASS ({len(elves)} ELF(s), {len(scripts)} linker script(s), sources scanned)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
