#!/usr/bin/env python3
"""Restart a collector during a live monitor and verify safe session resynchronization."""
from __future__ import annotations

import glob
import os
import re
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time


def start_collector(binary: str, socket_path: str) -> subprocess.Popen[str]:
    process = subprocess.Popen(
        [binary, "--allow-non-root", "--socket", socket_path,
         "--socket-group", "", "--socket-mode", "0600"],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={**os.environ, "TERM": os.environ.get("TERM", "xterm")},
    )
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"collector exited early: {out} {err}")
        if os.path.exists(socket_path):
            return process
        time.sleep(0.05)
    process.terminate()
    raise RuntimeError("collector socket was not created")


def stop(process: subprocess.Popen[str] | None) -> None:
    if process is None or process.poll() is not None:
        return
    process.terminate()
    try:
        process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill(); process.communicate()


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    first: subprocess.Popen[str] | None = None
    second: subprocess.Popen[str] | None = None
    with tempfile.TemporaryDirectory(prefix="rescue-restart-") as root:
        socket_path = os.path.join(root, "collector.sock")
        reports = os.path.join(root, "reports")
        os.mkdir(reports)
        first = start_collector(collector_binary, socket_path)

        pid, fd = pty.fork()
        if pid == 0:
            env = {**os.environ, "TERM": os.environ.get("TERM", "xterm-256color")}
            args = [rescue, "--no-config", "--calibration", "1", "--refresh", "50",
                    "--report-dir", reports, "--collector", "socket",
                    "--collector-socket", socket_path, "--require-collector",
                    "--allow-unprivileged-collector"]
            os.execve(rescue, args, env)

        output = bytearray()
        status: int | None = None
        try:
            time.sleep(3.0)
            stop(first); first = None
            deadline = time.monotonic() + 3.0
            while os.path.exists(socket_path) and time.monotonic() < deadline:
                time.sleep(0.02)
            second = start_collector(collector_binary, socket_path)
            time.sleep(5.0)
            os.write(fd, b"Rqs")
            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                readable, _, _ = select.select([fd], [], [], 0.1)
                if readable:
                    try: output.extend(os.read(fd, 65536))
                    except OSError: pass
                finished, candidate = os.waitpid(pid, os.WNOHANG)
                if finished == pid:
                    status = candidate
                    break
            if status is None:
                os.kill(pid, signal.SIGTERM)
                _, status = os.waitpid(pid, 0)
                raise RuntimeError("monitor did not exit after collector restart")
        finally:
            try: os.close(fd)
            except OSError: pass
            stop(first); stop(second)

        if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
            raise RuntimeError("monitor exited unsuccessfully: " + output.decode(errors="replace"))
        report_paths = glob.glob(os.path.join(reports, "rescue-report-*.html"))
        if len(report_paths) != 1:
            raise RuntimeError(f"expected one report, found {len(report_paths)}")
        report = open(report_paths[0], encoding="utf-8").read()
        required = ["Collector restarts/reconnects", "Collector session changed",
                    "event cursors were safely resynchronized", "version 13"]
        missing = [item for item in required if item not in report]
        if missing:
            raise RuntimeError(f"restart report missing {missing}")
        match = re.search(r"Collector restarts/reconnects</th><td>([0-9]+)/([0-9]+)", report)
        if match is None:
            raise RuntimeError("could not parse collector restart/reconnect counters")
        restart_count = int(match.group(1))
        reconnect_count = int(match.group(2))
        if restart_count != 1 or reconnect_count > 1:
            raise RuntimeError(
                f"unexpected restart/reconnect counters: {restart_count}/{reconnect_count}"
            )

    print("Collector restart/session resynchronization integration passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Collector restart integration failed: {error}", file=sys.stderr)
        raise SystemExit(1)
