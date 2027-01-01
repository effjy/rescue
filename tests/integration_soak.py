#!/usr/bin/env python3
"""Bounded unattended smoke/soak validation for collector health and report generation."""
from __future__ import annotations

import glob
import os
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import time


def wait_for_socket(path: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"collector exited early: {out} {err}")
        if os.path.exists(path): return
        time.sleep(0.05)
    raise RuntimeError("collector socket was not created")


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    duration = int(os.environ.get("RESCUE_SOAK_SECONDS", "15"))
    with tempfile.TemporaryDirectory(prefix="rescue-soak-") as root:
        socket_path = os.path.join(root, "collector.sock")
        reports = os.path.join(root, "reports"); os.mkdir(reports)
        runtime = os.path.join(root, "runtime"); os.mkdir(runtime, 0o700)
        test_env = {**os.environ, "TERM": os.environ.get("TERM", "xterm"),
                    "XDG_RUNTIME_DIR": runtime}
        collector = subprocess.Popen(
            [collector_binary, "--allow-non-root", "--socket", socket_path,
             "--socket-group", "", "--socket-mode", "0600"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=test_env,
        )
        wait_for_socket(socket_path, collector)
        pid, fd = pty.fork()
        if pid == 0:
            env = {**test_env, "TERM": os.environ.get("TERM", "xterm-256color")}
            args = [rescue, "--no-config", "--calibration", "1", "--refresh", "100",
                    "--report-dir", reports, "--collector", "socket",
                    "--collector-socket", socket_path, "--require-collector",
                    "--allow-unprivileged-collector"]
            os.execve(rescue, args, env)
        output = bytearray(); status = None
        try:
            end = time.monotonic() + duration
            while time.monotonic() < end:
                readable, _, _ = select.select([fd], [], [], 0.1)
                if readable:
                    try: output.extend(os.read(fd, 65536))
                    except OSError: pass
                if collector.poll() is not None:
                    out, err = collector.communicate()
                    raise RuntimeError(f"collector exited during soak: {out} {err}")
            os.write(fd, b"Rqs")
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                readable, _, _ = select.select([fd], [], [], 0.1)
                if readable:
                    try: output.extend(os.read(fd, 65536))
                    except OSError: pass
                finished, candidate = os.waitpid(pid, os.WNOHANG)
                if finished == pid:
                    status = candidate; break
            if status is None:
                os.kill(pid, signal.SIGTERM); _, status = os.waitpid(pid, 0)
                raise RuntimeError("monitor timed out after soak")
        finally:
            try: os.close(fd)
            except OSError: pass
            collector.terminate()
            try: collector.communicate(timeout=5)
            except subprocess.TimeoutExpired: collector.kill(); collector.communicate()
        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise RuntimeError("monitor failed during soak: " + output.decode(errors="replace"))
        paths = glob.glob(os.path.join(reports, "rescue-report-*.html"))
        if len(paths) != 1: raise RuntimeError(f"expected one report, found {len(paths)}")
        report = open(paths[0], encoding="utf-8").read()
        required = ["Rescue 0.7.18", "Collector session ID", "Collector session uptime",
                    "Collector restarts/reconnects</th><td>0/0", "response failures</th><td>",
                    "Process-event loss counters", "Executable-memory backend",
                    "Executable-memory mappings", "Observation retention"]
        missing = [item for item in required if item not in report]
        if missing: raise RuntimeError(f"soak report missing {missing}")
        client = re.search(r"Collector client requests/failures</th><td>(\d+)/(\d+)", report)
        server = re.search(r"Collector server requests/response failures</th><td>(\d+)/(\d+)", report)
        if not client or not server or int(client.group(2)) != 0 or int(server.group(2)) != 0:
            raise RuntimeError("collector health counters show a request or response failure")
        if int(client.group(1)) < 5 or int(server.group(1)) < 5:
            raise RuntimeError("soak did not exercise enough collector requests")
    print(f"Bounded unattended soak passed ({duration} seconds).")
    return 0


if __name__ == "__main__":
    try: raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Soak integration failed: {error}", file=sys.stderr)
        raise SystemExit(1)
