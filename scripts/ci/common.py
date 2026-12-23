#!/usr/bin/env python3
"""Shared helpers for the CI evidence scripts.

Every script in scripts/ci/ runs one real command, records its raw output in
an artifact file, and writes a short Markdown block to $GITHUB_STEP_SUMMARY
when it is set (a plain stdout print otherwise). There is no hidden state: the
recorded log is the evidence.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def run(command, log_path, env=None, cwd=ROOT, timeout=None):
    """Runs a command, records the full output, and returns (code, output)."""
    merged = os.environ.copy()
    if env:
        merged.update(env)
    try:
        result = subprocess.run(
            command,
            cwd=str(cwd),
            text=True,
            capture_output=True,
            env=merged,
            check=False,
            timeout=timeout,
        )
        code_out = result.returncode
        output = result.stdout + result.stderr
    except subprocess.TimeoutExpired as expired:
        code_out = 124
        output = (expired.stdout or "") + (expired.stderr or "")
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        output += f"\nTIMEOUT after {timeout}s\n"
    path = Path(log_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "$ " + " ".join(str(part) for part in command) + "\n"
        + output
        + f"\nexit: {code_out}\n",
        encoding="utf-8",
    )
    return code_out, output


def write_json(path, payload):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8")


def append_summary(markdown):
    """Writes the Markdown block to the GitHub step summary or stdout."""
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as summary:
            summary.write(markdown)
            if not markdown.endswith("\n"):
                summary.write("\n")
    else:
        print(markdown)


def require(condition, message):
    """Fails the script with a recorded reason."""
    if not condition:
        raise SystemExit(f"FAIL: {message}")
