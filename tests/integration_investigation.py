#!/usr/bin/env python3
"""Exercise Alpha3 live and active-watch process investigation."""

from __future__ import annotations

import os
import pty
import re
import select
import subprocess
import sys
import tempfile
import time


def wait_for_socket(path: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError("collector exited early: " + stdout + stderr)
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise RuntimeError("collector socket was not created")


def start_watch_and_detach(binary: str, arguments: list[str], environment: dict[str, str]) -> tuple[str, bytes, subprocess.Popen[str]]:
    pid, descriptor = pty.fork()
    if pid == 0:
        os.execve(binary, [binary, *arguments], environment)

    output = bytearray()
    started = time.monotonic()
    detached = False
    helper: subprocess.Popen[str] | None = None
    while time.monotonic() - started < 18.0:
        readable, _, _ = select.select([descriptor], [], [], 0.1)
        if readable:
            try:
                output.extend(os.read(descriptor, 65536))
            except OSError:
                pass
        elapsed = time.monotonic() - started
        if helper is None and elapsed >= 1.8:
            helper = subprocess.Popen(["sleep", "30"], text=True)
        if not detached and elapsed >= 5.0:
            if helper is None or helper.poll() is not None:
                raise RuntimeError("investigation helper exited before watch detachment")
            os.write(descriptor, b"d")
            detached = True
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            os.close(descriptor)
            text = output.decode("utf-8", errors="replace")
            if os.waitstatus_to_exitcode(status) != 0:
                raise RuntimeError("watch did not detach cleanly: " + text[-1500:])
            match = re.search(r"rescue --resume ([0-9a-f-]{36})", text)
            if not match:
                raise RuntimeError("detached watch did not publish a session ID")
            if helper is None:
                raise RuntimeError("watch helper was not started")
            return match.group(1), bytes(output), helper
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    os.close(descriptor)
    raise RuntimeError("watch detach timed out")


def stop_watch(binary: str, session_id: str, environment: dict[str, str]) -> None:
    pid, descriptor = pty.fork()
    if pid == 0:
        os.execve(binary, [binary, "--resume", session_id], environment)
    started = time.monotonic()
    sent = False
    output = bytearray()
    while time.monotonic() - started < 12.0:
        readable, _, _ = select.select([descriptor], [], [], 0.1)
        if readable:
            try:
                output.extend(os.read(descriptor, 65536))
            except OSError:
                pass
        if not sent and time.monotonic() - started >= 1.5:
            os.write(descriptor, b"qs")
            sent = True
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            os.close(descriptor)
            if os.waitstatus_to_exitcode(status) != 0:
                raise RuntimeError("watch did not stop cleanly: " +
                                   output.decode(errors="replace")[-1200:])
            return
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    os.close(descriptor)
    raise RuntimeError("watch stop timed out")


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: integration_investigation.py RESCUE_BINARY COLLECTOR_BINARY")
    binary = os.path.abspath(sys.argv[1])
    collector_binary = os.path.abspath(sys.argv[2])

    with tempfile.TemporaryDirectory(prefix="rescue-investigation-") as root:
        runtime = os.path.join(root, "runtime")
        reports = os.path.join(root, "reports")
        os.mkdir(runtime, 0o700)
        os.mkdir(reports, 0o700)
        socket_path = os.path.join(root, "collector.sock")
        environment = os.environ.copy()
        environment["XDG_RUNTIME_DIR"] = runtime
        environment["TERM"] = "xterm-256color"

        collector = subprocess.Popen(
            [collector_binary, "--allow-non-root", "--socket", socket_path,
             "--socket-group", "", "--socket-mode", "0600",
             "--no-process-events", "--no-network-events"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        helper = subprocess.Popen(["sleep", "30"], text=True)
        session_id = ""
        finalized_archive = ""
        finalized_start_ticks = ""
        try:
            wait_for_socket(socket_path, collector)
            common = ["--no-config", "--collector", "socket",
                      "--collector-socket", socket_path,
                      "--allow-unprivileged-collector", "--require-collector"]
            live = subprocess.run(
                [binary, "investigate", *common, "--pid", str(helper.pid),
                 "--history-limit", "32"],
                env=environment, text=True, capture_output=True, check=False,
            )
            if live.returncode != 0:
                raise RuntimeError("live investigation failed: " + live.stderr)
            required = ["Rescue process investigation", f"Identity: PID {helper.pid}",
                        "Current state: present", "Executable memory:",
                        "Attributed sockets:", "Trust note:"]
            missing = [value for value in required if value not in live.stdout]
            if missing:
                raise RuntimeError("live investigation output is incomplete: " + str(missing))
            match = re.search(r"start_time_ticks (\d+)", live.stdout)
            if not match:
                raise RuntimeError("live investigation did not expose start-time identity")
            start_ticks = match.group(1)

            exact = subprocess.run(
                [binary, "investigate", *common, "--pid", str(helper.pid),
                 "--start-time", start_ticks],
                env=environment, text=True, capture_output=True, check=False,
            )
            if exact.returncode != 0 or "Current state: present" not in exact.stdout:
                raise RuntimeError("exact identity investigation failed: " + exact.stderr)
            wrong = subprocess.run(
                [binary, "investigate", *common, "--pid", str(helper.pid),
                 "--start-time", str(int(start_ticks) + 1)],
                env=environment, text=True, capture_output=True, check=False,
            )
            if wrong.returncode == 0 or "does not match" not in wrong.stderr:
                raise RuntimeError("PID-reuse identity mismatch was not rejected")

            watch_arguments = [*common, "--calibration", "1", "--refresh", "50",
                               "--report-dir", reports]
            watched_helper: subprocess.Popen[str] | None = None
            try:
                session_id, _, watched_helper = start_watch_and_detach(
                    binary, watch_arguments, environment)
                time.sleep(0.5)
                history = subprocess.run(
                    [binary, "investigate", *common, "--pid", str(watched_helper.pid),
                     "--session", session_id, "--history-limit", "64"],
                    env=environment, text=True, capture_output=True, check=False,
                )
                if history.returncode != 0:
                    raise RuntimeError("active-watch investigation failed: " + history.stderr)
                history_required = [f"Watch session: {session_id}", "Archive:",
                                    "History status: loaded", "Identity-bound observations:", "#"]
                missing = [value for value in history_required if value not in history.stdout]
                if missing:
                    raise RuntimeError("active-watch history output is incomplete: " + str(missing) +
                                       "\n" + history.stdout[-2000:])
                archive_match = re.search(r"^Archive: (.+)$", history.stdout, re.MULTILINE)
                identity_match = re.search(r"start_time_ticks (\d+)", history.stdout)
                if not archive_match or not identity_match:
                    raise RuntimeError("active investigation did not expose archive and exact identity")
                finalized_archive = archive_match.group(1).strip()
                finalized_start_ticks = identity_match.group(1)
            finally:
                if watched_helper is not None:
                    watched_helper.terminate()
                    try:
                        watched_helper.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        watched_helper.kill()
                        watched_helper.wait()
            stop_watch(binary, session_id, environment)
            offline = subprocess.run(
                [binary, "investigate", "--no-config", "--archive", finalized_archive,
                 "--pid", str(watched_helper.pid), "--start-time", finalized_start_ticks,
                 "--history-limit", "64"],
                env=environment, text=True, capture_output=True, check=False,
            )
            if offline.returncode != 0:
                raise RuntimeError("finalized archive investigation failed: " + offline.stderr)
            offline_required = ["Current state: not queried (finalized archive)",
                                "Archive verification: valid finalized schema-v1 archive",
                                "verification repeated after replay",
                                "Identity-bound observations:",
                                "not claimed as signed evidence membership"]
            missing = [value for value in offline_required if value not in offline.stdout]
            if missing:
                raise RuntimeError("finalized archive investigation output is incomplete: " +
                                   str(missing) + "\n" + offline.stdout[-2500:])

            missing_start = subprocess.run(
                [binary, "investigate", "--no-config", "--archive", finalized_archive,
                 "--pid", str(watched_helper.pid)],
                env=environment, text=True, capture_output=True, check=False,
            )
            if missing_start.returncode == 0 or "requires --start-time" not in missing_start.stderr:
                raise RuntimeError("finalized investigation accepted a PID without start-time identity")
        finally:
            helper.terminate()
            try:
                helper.wait(timeout=3)
            except subprocess.TimeoutExpired:
                helper.kill()
                helper.wait()
            if session_id:
                # Best-effort cleanup if an assertion happened before normal stop.
                listed = subprocess.run([binary, "--resume"], env=environment,
                                        text=True, capture_output=True, check=False)
                if session_id in listed.stdout:
                    try:
                        stop_watch(binary, session_id, environment)
                    except Exception:
                        pass
            if collector.poll() is None:
                collector.terminate()
                try:
                    collector.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    collector.kill()
                    collector.wait()

    print("Process investigation integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
