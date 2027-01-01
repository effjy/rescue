#!/usr/bin/env python3
"""Exercise periodic evidence export, rotation, and multi-segment verification."""

from __future__ import annotations

import glob
import json
import os
import pty
import select
import subprocess
import sys
import tempfile
import time


def run(binary: str, private_key: str, evidence_dir: str, report_dir: str) -> str:
    pid, fd = pty.fork()
    if pid == 0:
        env = dict(os.environ)
        env.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, "--no-config", "--collector", "direct",
                            "--calibration", "1", "--refresh", "50",
                            "--report-dir", report_dir,
                            "--evidence-key", private_key,
                            "--evidence-dir", evidence_dir,
                            "--evidence-rotate", "1"], env)

    output = bytearray()
    # Parallel and instrumented builds may take several seconds to start.
    # Wait for real exports, then leave time to close the watch cleanly.
    started = time.monotonic()
    deadline = started + 20.0
    next_check = started + 3.6
    stop_sent = False
    status = None
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            now = time.monotonic()
            if not stop_sent and now >= next_check:
                next_check = now + 0.1
                files = glob.glob(os.path.join(evidence_dir, "rescue-evidence-*.jsonl"))
                if len(files) >= 2 or now >= deadline - 5.0:
                    try:
                        os.write(fd, b"qs")
                    except OSError:
                        pass
                    stop_sent = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, 15)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("periodic evidence terminal session timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Rescue did not exit cleanly: " + output.decode(errors="replace"))
    return output.decode(errors="replace")


def ordered_segments(directory: str) -> list[str]:
    # The timestamp has one-second precision and is followed by a random UUID.
    # A filename sort can invert two checkpoints published in the same second.
    by_index: dict[int, str] = {}
    for path in glob.glob(os.path.join(directory, "rescue-evidence-*.jsonl")):
        with open(path, encoding="utf-8") as stream:
            index = json.loads(stream.readline()).get("segment_index")
        if type(index) is not int or index < 0 or index in by_index:
            raise RuntimeError(f"invalid or duplicate evidence segment index: {index!r}")
        by_index[index] = path
    if sorted(by_index) != list(range(len(by_index))):
        raise RuntimeError("rotated segments must be contiguous starting at zero")
    return [by_index[i] for i in range(len(by_index))]


def main() -> int:
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-evidence-rotation-") as root:
            private_key = os.path.join(root, "private.pem")
            public_key = os.path.join(root, "public.pem")
            evidence_dir = os.path.join(root, "segments")
            os.mkdir(evidence_dir)
            subprocess.run([binary, "baseline", "keygen", "--no-config",
                            "--private", private_key, "--public", public_key],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            run(binary, private_key, evidence_dir, root)
            segments = ordered_segments(evidence_dir)
            if len(segments) < 2:
                raise RuntimeError(f"expected at least two rotated evidence segments, found {len(segments)}")
            verified = subprocess.run([binary, "evidence", "verify-chain", *segments,
                                       "--key", public_key], text=True, capture_output=True)
            if verified.returncode != 0 or "SIGNED/VALID CHAIN" not in verified.stdout:
                raise RuntimeError("rotated evidence chain did not verify: " + verified.stderr)
            broken = subprocess.run([binary, "evidence", "verify-chain", *reversed(segments),
                                     "--key", public_key], text=True, capture_output=True)
            if broken.returncode == 0:
                raise RuntimeError("reordered evidence segments unexpectedly verified")
    except (OSError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as error:
        print(f"Rescue evidence-rotation integration failed: {error}", file=sys.stderr)
        return 1
    print("Periodic evidence rotation and chain verification passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
