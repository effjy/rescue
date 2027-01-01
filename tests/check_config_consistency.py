#!/usr/bin/env python3
"""Verify the installed-binary default config and packaged example are identical."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]


def fail(message: str) -> int:
    print(f"configuration consistency FAILED: {message}", file=sys.stderr)
    return 1


def main() -> int:
    binary = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "rescue"
    if not binary.is_absolute():
        binary = (ROOT / binary).resolve()
    example = (ROOT / "rescue.conf.example").read_bytes()
    if not example.endswith(b"\n"):
        return fail("rescue.conf.example must end with a newline")

    header = example.splitlines()[0].decode("utf-8", errors="replace")
    if header != "# Rescue configuration defaults":
        return fail(f"unexpected default-config heading: {header!r}")
    if re.search(rb"^# Rescue [0-9]", example, re.MULTILINE):
        return fail("default config contains a stale hard-coded Rescue version label")

    completed = subprocess.run(
        [str(binary), "--dump-default-config"],
        cwd=ROOT,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode != 0:
        return fail(
            f"{binary.name} --dump-default-config exited {completed.returncode}: "
            f"{completed.stderr.decode('utf-8', errors='replace').strip()}"
        )
    if completed.stdout != example:
        return fail("rescue.conf.example differs byte-for-byte from --dump-default-config")

    print(
        "Configuration consistency passed: rescue.conf.example is the authoritative "
        "byte-identical built-in default configuration."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
