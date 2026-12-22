#!/usr/bin/env python3
"""Enforce the pqfirmware strict layer dependency matrix.

Scans the layered headers and sources under include/pqfw, src/ and bsp/ for
quoted includes of the form "pqfw/<layer>/..." and rejects any include that
is not permitted by the architecture matrix:

    core      -> (nothing but core/config)
    hal       -> core
    abi       -> core  (+ the vendored generated pqforge_hal header)
    crypto    -> core, hal, abi
    fips      -> core, hal, crypto
    protocol  -> core, hal, abi, fips
    boot      -> core, hal, abi, crypto, fault
    fault     -> core, hal
    app       -> every layer except bsp
    bsp       -> core, hal, abi, bsp/common

Exit code 0 when clean, 1 on any violation.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

LAYERS = (
    "core",
    "hal",
    "abi",
    "crypto",
    "fips",
    "protocol",
    "boot",
    "fault",
    "app",
)

ALLOWED = {
    "core": set(),
    "hal": {"core"},
    "abi": {"core"},
    "crypto": {"core", "hal", "abi"},
    "fips": {"core", "hal", "crypto"},
    "protocol": {"core", "hal", "abi", "fips"},
    "boot": {"core", "hal", "abi", "crypto", "fault"},
    "fault": {"core", "hal"},
    "app": set(LAYERS) - {"app"},
    # bsp must implement the MMIO contract, so it consumes abi/ register
    # definitions rather than inventing offsets of its own.
    "bsp": {"core", "hal", "abi"},
}

# The only foreign include allowed inside the layered tree: the vendored,
# generated pqforge_hal register header used by the ABI mirror.
VENDOR_ALLOWED = {"pqfirmware/vendor/pqforge_hal_regs.hpp"}

INCLUDE_RE = re.compile(r'^\s*#\s*include\s+"([^"]+)"', re.MULTILINE)


def layer_of(path: Path) -> str | None:
    parts = path.relative_to(ROOT).parts
    if parts[0] == "include" and len(parts) >= 3 and parts[1] == "pqfw":
        if len(parts) == 3 and parts[2] == "config.hpp":
            return "config"
        return parts[2]
    if parts[0] == "src" and len(parts) >= 3:
        return parts[1]
    if parts[0] == "bsp":
        return "bsp"
    return None


def source_files() -> list[Path]:
    patterns = [
        "include/pqfw/**/*.hpp",
        "src/**/*.cpp",
        "src/**/*.hpp",
        "bsp/**/*.cpp",
        "bsp/**/*.hpp",
    ]
    files: list[Path] = []
    for pattern in patterns:
        files.extend(sorted(ROOT.glob(pattern)))
    return [path for path in files if path.is_file()]


def main() -> int:
    violations: list[str] = []
    checked = 0
    for path in source_files():
        layer = layer_of(path)
        if layer in (None, "config"):
            continue
        checked += 1
        text = path.read_text(encoding="utf-8", errors="replace")
        for match in INCLUDE_RE.finditer(text):
            include = match.group(1)
            line = text.count("\n", 0, match.start()) + 1
            if include.startswith("pqfirmware/"):
                if layer == "abi" and include in VENDOR_ALLOWED:
                    continue
                violations.append(
                    f"{path.relative_to(ROOT)}:{line}: {layer} may not include {include}"
                )
                continue
            if not include.startswith("pqfw/"):
                continue
            target = include.split("/")[1]
            if target.endswith(".hpp"):
                target = target[: -len(".hpp")]
            if target == "config" or target == layer:
                continue
            if target in ALLOWED.get(layer, set()):
                continue
            violations.append(
                f"{path.relative_to(ROOT)}:{line}: {layer} may not include {include}"
            )

    for violation in violations:
        print(f"LAYER VIOLATION: {violation}")
    if violations:
        print(f"check_layer_deps: FAIL ({len(violations)} violation(s), {checked} files)")
        return 1
    print(f"check_layer_deps: PASS ({checked} files, matrix enforced)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
