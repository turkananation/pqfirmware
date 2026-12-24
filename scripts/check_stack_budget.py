#!/usr/bin/env python3
"""Static stack-budget audit for a declared platform budget (ADR 0008).

Method:
  1. Parse GCC/Clang -fstack-usage records (.su) for per-function frames and
     join them to the linked symbols (the .su name is the demangled function
     with its return type; the ELF name is mangled).
  2. Recover the real call graph from the linked ELF with objdump. x86-64,
     RISC-V (jal / auipc+jalr / tail) and ARM Thumb (bl / b / blx) are parsed.
     Tail calls are modelled as frame replacement, not as another frame.
  3. For RISC-V Rust objects there are no .su records: Rust emits neither
     -fstack-usage nor DWARF frame sizes for all functions. When --rust-lib is
     given, the symbols defined by that static library are identified in the
     ELF and their frames are reconstructed from the prologue:
       addi sp,sp,-N
       lui r,hi ; addi r,r,lo ; sub sp,sp,r
       li r,N  ; sub sp,sp,r
     tracking the running sp offset so scoped allocations and epilogues are
     handled, and taking the maximum offset. Unresolvable sp arithmetic is
     reported as dynamic and fails. The method is the one documented in
     docs/plans/STACK_BUDGET.md section 2.2; it is an upper bound for the
     paths the compiler emitted, not a formal proof.
  4. Sum frames along every root-to-leaf path (memoized DFS, cycle detection)
     and compare the worst path against --platform's declared budget from
     config/stack_budgets.txt (or --budget).
  5. Cross-check the linker script's reservation against the same budget.

GCC marks a frame `dynamic,bounded` when it adjusts the stack pointer for
outgoing call arguments; the reported size is the maximum including them. A
real VLA/alloca is reported as plain `dynamic`. Bounded frames are therefore
accepted with a printed note, plain dynamic frames fail.

Conservative reserves cover what a static call graph cannot see: each
indirect call site adds --indirect-reserve bytes, and each function that calls
an external (compiler helper, libc in host builds) adds --external-reserve.
This is a static approximation, not a formal proof of worst-case stack depth.

Usage:
    check_stack_budget.py --platform qemu_riscv32 --su-dir build-pqfw/rv32-measure \
        --elf build-pqfw/rv32-measure/pqfw_firmware_rv32_measure.elf \
        --rust-lib build-pqfw/rv32/cargo/..../libpqcore_rv32_shim.a \
        --objdump riscv64-unknown-elf-objdump --nm riscv64-unknown-elf-nm \
        --linker-script linker/qemu_riscv32.ld
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_stack_budget  # noqa: E402


# ---------------------------------------------------------------------------
# -fstack-usage records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SuRecord:
    function: str  # demangled, with return type and parameter list
    size: int
    qualifier: str
    origin: str


def parse_su(su_dir: Path) -> list[SuRecord]:
    records: list[SuRecord] = []
    for path in sorted(su_dir.rglob("*.su")):
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = raw.split("\t")
            if len(parts) < 2:
                continue
            # file:line:column:function - the function itself may contain
            # colons (C++ scope, return types), so split only three times.
            location = parts[0].split(":", 3)
            if len(location) < 4:
                continue
            function = location[3].strip()
            if not function:
                continue
            try:
                size = int(parts[1])
            except ValueError:
                continue
            qualifier = parts[2] if len(parts) > 2 else ""
            records.append(SuRecord(function, size, qualifier, str(path)))
    return records


# ---------------------------------------------------------------------------
# ELF symbols
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Symbol:
    address: int
    size: int
    name: str
    demangled: str


def demangle(names: list[str], cxxfilt: str) -> dict[str, str]:
    if not names:
        return {}
    try:
        result = subprocess.run(
            [cxxfilt],
            input="\n".join(names),
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return {name: name for name in names}
    demangled = result.stdout.splitlines()
    if len(demangled) != len(names):
        return {name: name for name in names}
    return dict(zip(names, demangled))


def elf_symbols(elf: Path, nm: str, cxxfilt: str) -> list[Symbol]:
    result = subprocess.run(
        [nm, "-S", "--defined-only", "--no-sort", str(elf)],
        capture_output=True,
        text=True,
        check=True,
    )
    raw: list[tuple[int, int, str]] = []
    for line in result.stdout.splitlines():
        match = re.match(
            r"^([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([TtWw])\s+(\S+)$", line.strip()
        )
        if not match:
            continue
        raw.append((int(match.group(1), 16), int(match.group(2), 16),
                    match.group(4)))
    names = [name for _, _, name in raw]
    pretty = demangle(names, cxxfilt)
    return [Symbol(address, size, name, pretty.get(name, name))
            for address, size, name in raw]


def archive_symbol_names(rust_lib: Path, nm: str) -> set[str]:
    result = subprocess.run(
        [nm, "--defined-only", "-j", str(rust_lib)],
        capture_output=True,
        text=True,
        check=True,
    )
    return {line.strip() for line in result.stdout.splitlines() if line.strip()}


# ---------------------------------------------------------------------------
# Call graph
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Edge:
    target: str
    tail: bool


def normalize_target(text: str) -> str | None:
    """'80000100 <foo+0x4>' -> 'foo'; '<.L3>' -> None (local label)."""
    match = re.search(r"<([^>]+)>", text)
    if not match:
        return None
    name = match.group(1).split("+", 1)[0]
    if name.startswith(".L") or name.startswith("$"):
        return None
    return name


def enclosing_symbol(target: int, symbols: list[Symbol]) -> str | None:
    best: Symbol | None = None
    for symbol in symbols:
        if symbol.address <= target < symbol.address + max(symbol.size, 1):
            if best is None or symbol.address > best.address:
                best = symbol
    return best.name if best else None


def riscv_register_value(registers: dict[str, int], text: str) -> int | None:
    text = text.strip()
    if text in registers:
        return registers[text]
    try:
        return int(text, 0)
    except ValueError:
        return None


def call_graph(
    elf: Path, objdump: str, symbols: list[Symbol]
) -> tuple[dict[str, set[Edge]], dict[str, int], dict[str, str], dict[str, int]]:
    disassembly = subprocess.run(
        [objdump, "-d", "--no-show-raw-insn", str(elf)],
        capture_output=True,
        text=True,
        check=True,
    )
    edges: dict[str, set[Edge]] = {}
    indirect: dict[str, int] = {}
    dynamic_sp: dict[str, str] = {}
    current: str | None = None
    # RISC-V/ARM per-function state.
    registers: dict[str, int] = {}
    auipc: dict[str, tuple[int, int]] = {}  # reg -> (pc, upper value)
    depth = 0
    max_depth = 0

    def new_function(name: str) -> None:
        nonlocal registers, auipc, depth, max_depth
        registers = {}
        auipc = {}
        depth = 0
        max_depth = 0
        edges.setdefault(name, set())

    def close_function() -> None:
        if current is not None and max_depth > 0:
            frames[current] = max(frames.get(current, 0), max_depth)

    frames: dict[str, int] = {}
    label_re = re.compile(r"^([0-9a-fA-F]+) <(.+)>:$")
    insn_re = re.compile(r"^\s*([0-9a-fA-F]+):\s+(\S+)\s*(.*)$")
    for line in disassembly.stdout.splitlines():
        stripped = line.strip()
        match = label_re.match(stripped)
        if match:
            name = match.group(2)
            # Local labels and mapping symbols are part of the enclosing
            # function: switching to them would split the frame and break the
            # running sp offset.
            if name.startswith(".L") or name.startswith("$"):
                continue
            close_function()
            current = name
            new_function(current)
            continue
        if current is None:
            continue
        match = insn_re.match(line)
        if not match:
            continue
        pc = int(match.group(1), 16)
        opcode = match.group(2)
        operands = [part.strip() for part in match.group(3).split(",")] \
            if match.group(3).strip() else []

        # --- x86-64 -------------------------------------------------------
        if opcode in ("call", "callq"):
            if operands and operands[0].startswith("*"):
                indirect[current] = indirect.get(current, 0) + 1
            else:
                target = normalize_target(operands[-1])
                if target and target != current:
                    edges[current].add(Edge(target, False))
            continue
        if opcode in ("jmp", "jmpq"):
            if operands and not operands[0].startswith("*"):
                target = normalize_target(operands[-1])
                if target and target != current:
                    edges[current].add(Edge(target, True))
            continue

        # --- ARM Thumb ----------------------------------------------------
        if opcode in ("bl", "blx"):
            if operands and operands[0].startswith("r"):
                indirect[current] = indirect.get(current, 0) + 1
            else:
                target = normalize_target(operands[-1] if operands else "")
                if target and target != current:
                    edges[current].add(Edge(target, False))
            continue
        if opcode in ("b", "b.w", "b.n"):
            target = normalize_target(operands[-1] if operands else "")
            if target and target != current:
                edges[current].add(Edge(target, True))
            continue

        # --- RISC-V -------------------------------------------------------
        if opcode == "addi" and len(operands) == 3:
            destination, source, immediate = operands
            try:
                value = int(immediate, 0)
            except ValueError:
                value = None
            if value is not None:
                if destination == "sp" and source == "sp":
                    depth -= value  # negative immediate raises depth
                    if depth < 0:
                        depth = 0
                    max_depth = max(max_depth, depth)
                elif source in registers:
                    registers[destination] = registers[source] + value
                elif source == "zero":
                    registers[destination] = value
                elif destination in registers:
                    del registers[destination]
            continue
        if opcode == "lui" and len(operands) == 2:
            try:
                registers[operands[0]] = int(operands[1], 0) << 12
            except ValueError:
                registers.pop(operands[0], None)
            continue
        if opcode == "li" and len(operands) == 2:
            try:
                registers[operands[0]] = int(operands[1], 0)
            except ValueError:
                registers.pop(operands[0], None)
            continue
        if opcode == "mv" and len(operands) == 2:
            if operands[1] in registers:
                registers[operands[0]] = registers[operands[1]]
            else:
                registers.pop(operands[0], None)
            continue
        if opcode in ("sub", "add") and len(operands) == 3:
            destination, left, right = operands
            if destination == "sp" and left == "sp":
                value = riscv_register_value(registers, right)
                if value is None:
                    dynamic_sp[current] = f"{opcode} sp,sp,{right}"
                elif opcode == "sub":
                    depth += value
                    max_depth = max(max_depth, depth)
                else:
                    depth = max(0, depth - value)
            continue
        if opcode == "auipc" and len(operands) == 2:
            try:
                auipc[operands[0]] = (pc, int(operands[1], 0) << 12)
            except ValueError:
                auipc.pop(operands[0], None)
            continue
        if opcode == "jal":
            if len(operands) >= 2:
                destination, target_text = operands[0], operands[-1]
            else:
                destination, target_text = "ra", (operands[0] if operands else "")
            target = normalize_target(target_text)
            if target and target != current:
                edges[current].add(Edge(target, destination == "zero"))
            continue
        if opcode in ("j", "tail"):
            target = normalize_target(operands[-1] if operands else "")
            if target and target != current:
                edges[current].add(Edge(target, True))
            continue
        if opcode in ("jalr", "jr"):
            # jalr rd, off(rs) / jalr off(rs) / jr rs
            text = operands[-1] if operands else ""
            destination = operands[0] if len(operands) >= 2 else "ra"
            match_mem = re.match(r"^(-?\d+)\((\w+)\)$", text)
            if opcode == "jalr" and len(operands) >= 2 and match_mem:
                offset = int(match_mem.group(1))
                register = match_mem.group(2)
                if register in auipc:
                    base_pc, upper = auipc[register]
                    target = enclosing_symbol(base_pc + upper + offset, symbols)
                    if target and target != current:
                        edges[current].add(Edge(target, destination == "zero"))
                    continue
                if register == "ra" and destination in ("zero", "x0"):
                    continue  # return
            if opcode == "jr" and operands and operands[0] == "ra":
                continue  # return
            indirect[current] = indirect.get(current, 0) + 1
            continue
    close_function()
    return edges, indirect, dynamic_sp, frames


# ---------------------------------------------------------------------------
# Worst path
# ---------------------------------------------------------------------------


def worst_path(
    frames: dict[str, int],
    edges: dict[str, set[Edge]],
    indirect: dict[str, int],
    indirect_reserve: int,
    external_reserve: int,
) -> tuple[int, str, list[str]]:
    functions = set(frames) | set(edges)
    effective: dict[str, int] = {}
    for function in functions:
        calls = edges.get(function, set())
        external = any(target.target not in functions for target in calls)
        effective[function] = (
            frames.get(function, 0)
            + indirect.get(function, 0) * indirect_reserve
            + (external_reserve if external else 0)
        )

    targeted = {edge.target for calls in edges.values() for edge in calls}
    roots = sorted(function for function in functions if function not in targeted)
    if not roots:
        roots = sorted(functions)

    color: dict[str, int] = {}
    memo: dict[str, int] = {}
    best_choice: dict[str, str | None] = {}
    cycle: list[str] = []

    def visit(function: str) -> int:
        state = color.get(function, 0)
        if state == 1:
            cycle.append(function)
            return 0
        if state == 2:
            return memo[function]
        color[function] = 1
        best_normal = 0
        best_tail = 0
        chosen: str | None = None
        for edge in edges.get(function, ()):
            if edge.target not in effective:
                continue
            value = visit(edge.target)
            if edge.tail:
                if value > best_tail:
                    best_tail = value
            elif value > best_normal:
                best_normal = value
                chosen = edge.target
        total = max(effective.get(function, 0) + best_normal, best_tail)
        if best_tail > effective.get(function, 0) + best_normal:
            chosen = None  # the tail callee's path replaces this frame
        memo[function] = total
        best_choice[function] = chosen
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
        current = best_choice.get(current)
        guard += 1
    return worst_total, " -> ".join(path), cycle


# ---------------------------------------------------------------------------
# Linker reservation
# ---------------------------------------------------------------------------


def linker_stack_size(script: Path) -> int | None:
    text = script.read_text(encoding="utf-8", errors="replace")
    # Product scripts define _stack_budget; host/ARM scripts define
    # _stack_size directly. A measurement override is not the budget.
    for symbol in ("_stack_budget", "_stack_size"):
        match = re.search(
            rf"^\s*{symbol}\s*=\s*(0x[0-9A-Fa-f]+|\d+)\s*;", text, re.MULTILINE
        )
        if match:
            return int(match.group(1), 0)
    return None


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--su-dir", type=Path)
    parser.add_argument("--platform")
    parser.add_argument("--budget", type=int)
    parser.add_argument("--linker-script", type=Path)
    parser.add_argument("--elf", type=Path)
    parser.add_argument("--rust-lib", type=Path,
                        help="Rust staticlib whose ELF symbols need frame "
                             "reconstruction (no .su records exist)")
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--nm", default="nm")
    parser.add_argument("--cxxfilt", default="c++filt")
    parser.add_argument("--indirect-reserve", type=int, default=256)
    parser.add_argument("--external-reserve", type=int, default=256)
    args = parser.parse_args(argv)

    budget = args.budget if args.budget is not None else 65536
    if args.platform:
        platforms = gen_stack_budget.load_table()
        platform = gen_stack_budget.by_name(platforms, args.platform)
        if args.budget is not None and args.budget != platform.budget:
            print(f"check_stack_budget: FAIL: --budget {args.budget} disagrees "
                  f"with the table's {platform.budget} for {platform.name}")
            return 1
        budget = platform.budget
        print(f"check_stack_budget: platform {platform.name}, declared "
              f"budget {budget} bytes (config/stack_budgets.txt)")

    if args.rust_lib and not (args.elf and args.elf.exists()):
        print("check_stack_budget: FAIL: --rust-lib needs the linked --elf")
        return 1

    records: list[SuRecord] = []
    if args.su_dir:
        if not args.su_dir.exists():
            print(f"check_stack_budget: FAIL: {args.su_dir} does not exist")
            return 1
        records = parse_su(args.su_dir)
    if not records and not args.rust_lib:
        print("check_stack_budget: FAIL: no .su records found and no "
              "--rust-lib to reconstruct from")
        return 1

    dynamic: list[SuRecord] = []
    bounded: list[SuRecord] = []
    for record in records:
        if "dynamic" in record.qualifier:
            (bounded if "bounded" in record.qualifier else dynamic).append(record)

    problems: list[str] = []
    frames: dict[str, int] = {}
    symbols: list[Symbol] = []
    if args.elf and args.elf.exists():
        symbols = elf_symbols(args.elf, args.nm, args.cxxfilt)
        by_base: list[tuple[str, str, str]] = []  # (base, args, symbol name)
        for symbol in symbols:
            base, _, rest = symbol.demangled.partition("(")
            by_base.append((base, "(" + rest if rest else "", symbol.name))
        unmatched = 0
        for record in records:
            text = record.function
            if text.startswith("virtual "):
                text = text[len("virtual "):]
            base, _, rest = text.partition("(")
            arguments = "(" + rest if rest else ""
            normalized_args = re.sub(r"\s+", "", arguments)
            candidates = [
                (len(candidate_base), name)
                for candidate_base, candidate_args, name in by_base
                if base.endswith(candidate_base)
                and re.sub(r"\s+", "", candidate_args) == normalized_args
            ]
            if not candidates:
                candidates = [
                    (len(candidate_base), name)
                    for candidate_base, _, name in by_base
                    if base.endswith(candidate_base)
                ]
            if candidates:
                _, name = max(candidates)
                frames[name] = max(frames.get(name, 0), record.size)
            else:
                unmatched += 1
        if unmatched:
            print(f"check_stack_budget: note: {unmatched} .su record(s) have no "
                  "matching ELF symbol")
    else:
        for record in records:
            frames[record.function] = max(frames.get(record.function, 0),
                                          record.size)

    edges: dict[str, set[Edge]] = {}
    indirect: dict[str, int] = {}
    if args.elf and args.elf.exists():
        edges, indirect, dynamic_sp, riscv_frames = call_graph(
            args.elf, args.objdump, symbols
        )
        if dynamic_sp:
            for name, text in sorted(dynamic_sp.items()):
                # A .su record already bounds the frame; the reconstruction's
                # note only matters where no compiler record exists.
                if name in frames:
                    continue
                problems.append(f"dynamic stack adjustment in {name}: {text}")
        if args.rust_lib:
            if not args.rust_lib.exists():
                problems.append(f"Rust library {args.rust_lib} does not exist")
            else:
                rust_names = archive_symbol_names(args.rust_lib, args.nm)
                matched = 0
                for symbol in symbols:
                    is_rust = symbol.name in rust_names or any(
                        symbol.name.startswith(name + ".")
                        or (".llvm." in symbol.name
                            and symbol.name.split(".llvm.")[0] in rust_names)
                        for name in rust_names
                    )
                    if not is_rust:
                        continue
                    matched += 1
                    if symbol.name in riscv_frames:
                        frames[symbol.name] = max(frames.get(symbol.name, 0),
                                                  riscv_frames[symbol.name])
                if matched == 0:
                    problems.append(
                        "no ELF symbol matches the Rust static library; the "
                        "Rust frames could not be reconstructed")
                else:
                    print(f"check_stack_budget: reconstructed {len(riscv_frames)} "
                          f"RISC-V frame(s), {matched} Rust symbol(s) identified")

    worst = 0
    path_text = ""
    cycle: list[str] = []
    indirect_sites = 0
    if edges:
        worst, path_text, cycle = worst_path(
            frames, edges, indirect, args.indirect_reserve,
            args.external_reserve
        )
        if cycle:
            problems.append(f"recursion detected: {' -> '.join(cycle)}")
        indirect_sites = sum(indirect.values())
    else:
        print("check_stack_budget: WARNING: no ELF call graph, using largest "
              "single frame")
        worst = max(frames.values(), default=0)

    if args.linker_script:
        declared = linker_stack_size(args.linker_script)
        if declared is None:
            problems.append(f"{args.linker_script}: no _stack_size definition")
        elif declared != budget:
            problems.append(
                f"linker reserves {declared} bytes but budget is {budget}"
            )

    for record in bounded:
        print(f"STACK GATE: bounded dynamic frame accepted (reported size is "
              f"the maximum): {record.function} ({record.qualifier})")
    for record in dynamic:
        print(f"STACK GATE: dynamic stack allocation: {record.function} "
              f"({record.qualifier})")
    if dynamic:
        print("check_stack_budget: FAIL (dynamic stack usage is not provable)")
        return 1

    print(f"check_stack_budget: {len(frames)} functions with frames, "
          f"{indirect_sites} indirect call site(s)")
    if path_text:
        print(f"  worst static path: {path_text}")
    print(f"  worst static depth: {worst} bytes")
    print(f"  budget:             {budget} bytes")
    if args.linker_script:
        print(f"  linker reservation: {linker_stack_size(args.linker_script)} bytes")

    if worst > budget:
        problems.append(f"worst path {worst} exceeds budget {budget}")
    for problem in problems:
        print(f"STACK GATE: {problem}")
    if problems:
        print("check_stack_budget: FAIL")
        return 1
    print("check_stack_budget: PASS (static approximation, not a formal proof)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
