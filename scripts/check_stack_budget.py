#!/usr/bin/env python3
"""Static stack-budget audit for the 64 KiB normative budget.

Method:
  1. Parse GCC/Clang -fstack-usage records (.su) for per-function frames.
  2. Recover the real call graph from the linked ELF with objdump.
  3. Sum frames along every root-to-leaf path (memoized DFS, cycle detection)
     and compare the worst path against the budget.
  4. Cross-check the linker script's stack reservation against the same budget.

Conservative reserves cover what a static call graph cannot see: each
indirect call site adds --indirect-reserve bytes, and each function that calls
an external (compiler helper, libc in host builds) adds --external-reserve.
This is a static approximation, not a formal proof of worst-case stack depth.

Usage:
    check_stack_budget.py --su-dir build-pqfw/su --budget 65536 \
        --linker-script linker/host_sim.ld --elf build-pqfw/pqfw_firmware_sim.elf
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path


def parse_su(su_dir: Path) -> tuple[dict[str, int], list[str]]:
    frames: dict[str, int] = {}
    dynamic: list[str] = []
    for path in sorted(su_dir.rglob("*.su")):
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = raw.split("\t")
            if len(parts) < 2:
                continue
            location = parts[0]
            function = location.rsplit(":", 1)[-1].strip()
            if not function:
                continue
            try:
                size = int(parts[1])
            except ValueError:
                continue
            qualifier = parts[2] if len(parts) > 2 else ""
            if "dynamic" in qualifier:
                dynamic.append(f"{function} ({qualifier})")
            if function not in frames or size > frames[function]:
                frames[function] = size
    return frames, dynamic


def call_graph(elf: Path) -> tuple[dict[str, set[str]], dict[str, int]]:
    disassembly = subprocess.run(
        ["objdump", "-d", "--no-show-raw-insn", str(elf)],
        capture_output=True,
        text=True,
        check=True,
    )
    label_re = re.compile(r"^[0-9a-f]+ <(.+)>:$")
    call_re = re.compile(r"\bcall\s+[0-9a-f]+\s+<([^>]+)>")
    edges: dict[str, set[str]] = {}
    indirect: dict[str, int] = {}
    current: str | None = None
    for line in disassembly.stdout.splitlines():
        stripped = line.strip()
        match = label_re.match(stripped)
        if match:
            current = match.group(1)
            edges.setdefault(current, set())
            continue
        if current is None:
            continue
        match = call_re.search(stripped)
        if match:
            edges[current].add(match.group(1))
            continue
        if re.search(r"\bcall\s+\*", stripped):
            indirect[current] = indirect.get(current, 0) + 1
    return edges, indirect


def worst_path(
    frames: dict[str, int],
    edges: dict[str, set[str]],
    indirect: dict[str, int],
    indirect_reserve: int,
    external_reserve: int,
) -> tuple[int, str, list[str]]:
    functions = set(frames) | set(edges)
    effective: dict[str, int] = {}
    for function in functions:
        calls = edges.get(function, set())
        external = any(target not in frames for target in calls)
        effective[function] = (
            frames.get(function, 0)
            + indirect.get(function, 0) * indirect_reserve
            + (external_reserve if external else 0)
        )

    targeted = {target for calls in edges.values() for target in calls}
    roots = sorted(function for function in functions if function not in targeted)
    if not roots:
        roots = sorted(functions)

    color: dict[str, int] = {}
    memo: dict[str, int] = {}
    best_child: dict[str, str | None] = {}
    cycle: list[str] = []

    def visit(function: str) -> int:
        state = color.get(function, 0)
        if state == 1:
            cycle.append(function)
            return 0
        if state == 2:
            return memo[function]
        color[function] = 1
        best = 0
        child_best: str | None = None
        for child in edges.get(function, ()):
            if child not in effective:
                continue
            value = visit(child)
            if value > best:
                best = value
                child_best = child
        total = effective.get(function, 0) + best
        memo[function] = total
        best_child[function] = child_best
        color[function] = 2
        return total

    worst_root = ""
    worst_total = 0
    for root in roots:
        total = visit(root)
        if total > worst_total:
            worst_total = total
            worst_root = root
    path: list[str] = []
    current: str | None = worst_root
    guard = 0
    while current is not None and guard <= len(functions):
        path.append(current)
        current = best_child.get(current)
        guard += 1
    return worst_total, " -> ".join(path), cycle


def linker_stack_size(script: Path) -> int | None:
    text = script.read_text(encoding="utf-8", errors="replace")
    # The product scripts define _stack_budget (the locked 64 KiB decision) and
    # derive _stack_size from an optional measurement override; a measurement
    # image must never be mistaken for the budget.
    match = re.search(r"_stack_(?:budget|size)\s*=\s*(0x[0-9A-Fa-f]+|\d+)", text)
    if not match:
        return None
    return int(match.group(1), 0)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--su-dir", required=True, type=Path)
    parser.add_argument("--budget", type=int, default=65536)
    parser.add_argument("--linker-script", type=Path)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--indirect-reserve", type=int, default=256)
    parser.add_argument("--external-reserve", type=int, default=256)
    args = parser.parse_args(argv)

    if not args.su_dir.exists():
        print(f"check_stack_budget: FAIL: {args.su_dir} does not exist")
        return 1
    frames, dynamic = parse_su(args.su_dir)
    if not frames:
        print("check_stack_budget: FAIL: no .su records found")
        return 1
    if dynamic:
        for entry in dynamic:
            print(f"STACK GATE: dynamic stack allocation: {entry}")
        print("check_stack_budget: FAIL (dynamic stack usage is not provable)")
        return 1

    problems: list[str] = []
    worst = 0
    path_text = ""
    if args.elf and args.elf.exists():
        edges, indirect = call_graph(args.elf)
        worst, path_text, cycle = worst_path(
            frames, edges, indirect, args.indirect_reserve, args.external_reserve
        )
        if cycle:
            problems.append(f"recursion detected: {' -> '.join(cycle)}")
        indirect_sites = sum(indirect.values())
    else:
        print("check_stack_budget: WARNING: no ELF, using largest single frame")
        worst = max(frames.values())
        indirect_sites = 0

    if args.linker_script:
        declared = linker_stack_size(args.linker_script)
        if declared is None:
            problems.append(f"{args.linker_script}: no _stack_size definition")
        elif declared != args.budget:
            problems.append(
                f"linker reserves {declared} bytes but budget is {args.budget}"
            )

    print(f"check_stack_budget: {len(frames)} functions, {indirect_sites} indirect call site(s)")
    if path_text:
        print(f"  worst static path: {path_text}")
    print(f"  worst static depth: {worst} bytes")
    print(f"  budget:             {args.budget} bytes")
    if args.linker_script:
        print(f"  linker reservation: {linker_stack_size(args.linker_script)} bytes")

    if worst > args.budget:
        problems.append(f"worst path {worst} exceeds budget {args.budget}")
    for problem in problems:
        print(f"STACK GATE: {problem}")
    if problems:
        print("check_stack_budget: FAIL")
        return 1
    print("check_stack_budget: PASS (static approximation, not a formal proof)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
