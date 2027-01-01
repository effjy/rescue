#!/usr/bin/env python3
"""Regression: baseline calibration pins the on-demand collector across requests."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time


def wait_for_socket(path: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate(timeout=1)
            raise RuntimeError(
                f"collector exited before socket became ready ({process.returncode})\n"
                f"stdout:\n{stdout}\nstderr:\n{stderr}"
            )
        time.sleep(0.02)
    raise RuntimeError("collector socket did not become ready")


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector = os.path.join(os.path.dirname(rescue), "rescue-collector")
    if os.geteuid() != 0:
        print("Baseline collector-lease regression SKIPPED (requires UID 0 test runner).")
        return 0

    try:
        with tempfile.TemporaryDirectory(prefix="rescue-baseline-lease-") as root:
            socket_path = os.path.join(root, "collector.sock")
            candidate = os.path.join(root, "candidate.baseline")
            config = os.path.join(root, "rescue.conf")
            with open(config, "w", encoding="utf-8") as handle:
                handle.write("[collector]\nmode = socket\nsocket = " + socket_path + "\n")
            server = subprocess.Popen(
                [collector, "--socket", socket_path, "--socket-mode", "0600",
                 "--socket-group", "root", "--idle-exit-ms", "100",
                 "--no-process-events", "--no-network-events"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                wait_for_socket(socket_path, server)
                result = subprocess.run(
                    [rescue, "baseline", "create", "--config", config,
                     "--calibration", "1", "--output", candidate, "--force"],
                    text=True, capture_output=True, timeout=30,
                )
                if result.returncode != 0:
                    raise RuntimeError(
                        "baseline create failed under 100 ms collector idle timeout\n"
                        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
                    )
                if not os.path.isfile(candidate):
                    raise RuntimeError("baseline candidate was not written")

                # Baseline capture has returned, so its lease must be closed. The standalone
                # collector should now take its ordinary 100 ms idle exit path exactly once.
                try:
                    stdout, stderr = server.communicate(timeout=5)
                except subprocess.TimeoutExpired as exc:
                    raise RuntimeError("collector did not idle-exit after baseline lease closed") from exc
                if server.returncode != 0:
                    raise RuntimeError(
                        f"collector exited unsuccessfully ({server.returncode})\n"
                        f"stdout:\n{stdout}\nstderr:\n{stderr}"
                    )
                if stdout.count("rescue-collector listening on ") != 1:
                    raise RuntimeError("baseline capture did not remain on one collector instance")
                if "exiting after idle watch-lease timeout" not in stdout:
                    raise RuntimeError("collector did not use the expected idle-exit path")
                if stderr.strip():
                    raise RuntimeError("collector emitted unexpected stderr: " + stderr.strip())
            finally:
                if server.poll() is None:
                    server.terminate()
                    try:
                        server.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        server.wait(timeout=3)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"Baseline collector-lease regression failed: {error}", file=sys.stderr)
        return 1

    print("Baseline collector lease / short-idle lifecycle regression passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
