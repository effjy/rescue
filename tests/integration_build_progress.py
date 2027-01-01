#!/usr/bin/env python3
"""Rescue 0.7.11 quiet-build progress/verbose-mode contract regression."""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAKE = os.environ.get("MAKE", "make")


def run_pty(args: list[str]) -> tuple[int, bytes]:
    master, slave = pty.openpty()
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env.pop("NO_COLOR", None)
    proc = subprocess.Popen(
        args,
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=slave,
        stderr=slave,
        env=env,
        close_fds=True,
    )
    os.close(slave)
    chunks: list[bytes] = []
    try:
        while True:
            ready, _, _ = select.select([master], [], [], 0.25)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                chunks.append(chunk)
            if proc.poll() is not None and not ready:
                try:
                    while True:
                        chunk = os.read(master, 65536)
                        if not chunk:
                            break
                        chunks.append(chunk)
                except OSError:
                    pass
                break
    finally:
        os.close(master)
    return proc.wait(), b"".join(chunks)


def require(condition: bool, message: str, output: bytes | str = b"") -> None:
    if condition:
        return
    print(f"ERROR: {message}", file=sys.stderr)
    if output:
        if isinstance(output, bytes):
            print(output.decode("utf-8", errors="replace"), file=sys.stderr)
        else:
            print(output, file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    quiet_rc, quiet = run_pty([MAKE, "--no-print-directory", "build-progress-self-test"])
    require(quiet_rc == 0, "quiet PTY self-test failed", quiet)
    require(b"\x1b[1;36m" in quiet and b"\x1b[1;32m" in quiet, "quiet PTY mode did not emit configured colors", quiet)
    require(b"Compiling build-progress self-test" in quiet, "quiet PTY status label missing", quiet)
    require(re.search(rb"\[\s*1%\]", quiet) is not None, "quiet PTY percentage missing", quiet)
    for frame in (b"|", b"/", "—".encode("utf-8"), b"\\"):
        require(frame in quiet, f"spinner frame {frame!r} missing", quiet)
    require(b"sleep 0.45" not in quiet, "quiet mode leaked the underlying command", quiet)

    verbose = subprocess.run(
        [MAKE, "--no-print-directory", "V=2", "build-progress-self-test"],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        env=os.environ.copy(),
    )
    require(verbose.returncode == 0, "V=2 self-test failed", verbose.stdout)
    require(b"sleep 0.45" in verbose.stdout, "V=2 did not restore the exact command echo", verbose.stdout)
    require(b"Compiling build-progress self-test" not in verbose.stdout, "V=2 still used quiet progress UI", verbose.stdout)
    require(b"\x1b[" not in verbose.stdout, "V=2 emitted quiet-mode color escapes", verbose.stdout)

    failure = subprocess.run(
        [MAKE, "--no-print-directory", "build-progress-failure-self-test"],
        cwd=ROOT,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
        env=os.environ.copy(),
    )
    require(failure.returncode != 0, "synthetic quiet-build failure unexpectedly passed", failure.stdout)
    require(b"FAILED" in failure.stdout, "quiet failure did not emit failure status", failure.stdout)
    require(b"Command: false" in failure.stdout, "quiet failure did not expose the failed command", failure.stdout)

    print("Quiet build progress, color/spinner, V=2 verbose, and failure-diagnostic contracts passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
