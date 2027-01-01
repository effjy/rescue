#!/usr/bin/env python3
"""End-to-end privilege-separation protocol test using a development user collector."""

from __future__ import annotations

import glob
import os
import pty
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
            stdout, stderr = process.communicate()
            raise RuntimeError(f"collector exited early: {stdout} {stderr}")
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise RuntimeError("collector socket was not created")


def run_terminal(binary: str, arguments: list[str], report_dir: str) -> str:
    pid, fd = pty.fork()
    if pid == 0:
        environment = dict(os.environ)
        environment.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], environment)

    output = bytearray()
    deadline = time.monotonic() + 15.0
    sent = False
    status = None
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            if not sent and time.monotonic() + 13.0 > deadline:
                os.write(fd, b"hphRqs")
                sent = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, signal.SIGTERM)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("collector-backed terminal session timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Rescue did not exit cleanly: " + output.decode(errors="replace"))
    reports = glob.glob(os.path.join(report_dir, "rescue-report-*.html"))
    if len(reports) != 1:
        raise RuntimeError(f"expected one collector HTML report, found {len(reports)}")
    with open(reports[0], "r", encoding="utf-8") as report_file:
        return report_file.read()


def main() -> int:
    rescue_binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    collector: subprocess.Popen[str] | None = None
    listener: subprocess.Popen[str] | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-collector-integration-") as root:
            socket_path = os.path.join(root, "collector.sock")
            reports = os.path.join(root, "reports")
            os.mkdir(reports)
            collector = subprocess.Popen(
                [collector_binary, "--allow-non-root", "--socket", socket_path,
                 "--socket-group", "", "--socket-mode", "0600"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            wait_for_socket(socket_path, collector)
            listener = subprocess.Popen(
                [sys.executable, "-c",
                 "import os,socket,time; "
                 "s=socket.socket(); s.bind(('127.0.0.1',0)); s.listen(); "
                 "print(f'{os.getpid()} {s.getsockname()[1]}', flush=True); time.sleep(30)"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            identity = listener.stdout.readline().strip() if listener.stdout else ""
            listener_pid_text, listener_port = identity.split()
            report = run_terminal(
                rescue_binary,
                ["--no-config", "--calibration", "1", "--refresh", "50",
                 "--report-dir", reports, "--collector", "socket",
                 "--collector-socket", socket_path, "--require-collector",
                 "--allow-unprivileged-collector"],
                reports,
            )
            required = [
                "Rescue 0.7.18",
                "SOCKET/POLLING",
                "Collector runtime state",
                "Collector peer credentials",
                "Process-event telemetry",
                "POLLING FALLBACK",
                "collector connected",
                "Persistence Surface Coverage Ledger v1",
                "persistence_absence_claimed=false",
                "RIVET Stable Accounting-Scope Delta Binding v1",
                "stable_scope_delta_binding=membership-at-both-endpoints-only",
                "per_principal_delta_allocation=not_implemented",
                "quantitative_resource_allocation=not_implemented",
                "resource_causality=not_claimed",
                "semantic_bpf_attribution=not_implemented",
                "resource_reconciliation=not_implemented",
                "malware_classification=not_implemented",
                "Network attribution",
                "Executable-memory backend",
                "Executable memory mappings",
                "Attributed network sockets",
                "version 13",
            ]
            required.extend([f"127.0.0.1:{listener_port}", f"PID {listener_pid_text} / UID"])
            missing = [value for value in required if value not in report]
            if missing:
                raise RuntimeError(f"collector report missing expected values: {missing}")

            listener.terminate()
            listener.wait(timeout=5)
            listener = None

            collector.send_signal(signal.SIGTERM)
            collector.wait(timeout=5)
            collector = None
            failed = subprocess.run(
                [rescue_binary, "--no-config", "--collector", "socket",
                 "--collector-socket", socket_path, "--require-collector",
                 "--allow-unprivileged-collector"],
                text=True, capture_output=True,
            )
            if failed.returncode != 4 or "Required collector unavailable" not in failed.stderr:
                raise RuntimeError("required-collector startup failure did not return exit code 4")
    except (OSError, RuntimeError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        print(f"Rescue collector integration test failed: {error}", file=sys.stderr)
        return 1
    finally:
        if listener is not None and listener.poll() is None:
            listener.terminate()
            try:
                listener.wait(timeout=3)
            except subprocess.TimeoutExpired:
                listener.kill()
                listener.wait()
        if collector is not None and collector.poll() is None:
            collector.send_signal(signal.SIGTERM)
            try:
                collector.wait(timeout=3)
            except subprocess.TimeoutExpired:
                collector.kill()
                collector.wait()

    print("Rescue collector protocol integration tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
