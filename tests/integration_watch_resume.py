#!/usr/bin/env python3
"""Exercise persistent watch detach, list, exact resume, report, and finalization."""

import glob
import gzip
import fcntl
import json
import os
import pty
import re
import select
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid


def run_terminal(binary, arguments, actions, environment, timeout_seconds=30):
    pid, descriptor = pty.fork()
    if pid == 0:
        os.execve(binary, [binary] + arguments, environment)

    output = bytearray()
    started = time.monotonic()
    action_index = 0
    terminal_ended = False
    while time.monotonic() - started < timeout_seconds:
        readable, _, _ = select.select([descriptor], [], [], 0.1)
        if readable:
            try:
                data = os.read(descriptor, 65536)
            except OSError:
                terminal_ended = True
                data = b""
            if data:
                output.extend(data)
        while action_index < len(actions) and time.monotonic() - started >= actions[action_index][0]:
            os.write(descriptor, actions[action_index][1])
            action_index += 1
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            return os.waitstatus_to_exitcode(status), bytes(output)
        if terminal_ended:
            waited, status = os.waitpid(pid, 0)
            return os.waitstatus_to_exitcode(status), bytes(output)

    os.kill(pid, 9)
    os.waitpid(pid, 0)
    raise RuntimeError("persistent watch terminal session timed out")



def start_then_kill_terminal_client(binary, arguments, environment, delay_seconds=3.0):
    """Start a watch, kill only the initiating terminal client, and leave broker/engine alive."""
    pid, descriptor = pty.fork()
    if pid == 0:
        os.execve(binary, [binary] + arguments, environment)
    output = bytearray()
    deadline = time.monotonic() + delay_seconds
    while time.monotonic() < deadline:
        readable, _, _ = select.select([descriptor], [], [], 0.1)
        if readable:
            try:
                data = os.read(descriptor, 65536)
            except OSError:
                data = b""
            if data:
                output.extend(data)
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            os.close(descriptor)
            raise RuntimeError("watch client exited before terminal-loss test: " +
                               output.decode(errors="replace"))
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    os.close(descriptor)
    time.sleep(0.5)
    return bytes(output)


def set_terminal_size(descriptor, rows, columns):
    fcntl.ioctl(descriptor, 0x5414, struct.pack("HHHH", rows, columns, 0, 0))


def run_resumed_terminal_with_resizes(binary, session_id, environment, timeout_seconds=20):
    pid, descriptor = pty.fork()
    if pid == 0:
        os.execve(binary, [binary, "--resume", session_id], environment)

    set_terminal_size(descriptor, 40, 120)
    output = bytearray()
    started = time.monotonic()
    resize_schedule = [(0.8, 42, 122), (1.2, 36, 100), (1.6, 40, 120)]
    action_schedule = [(2.2, b"R"), (3.5, b"q"), (3.9, b"s")]
    resize_index = 0
    action_index = 0
    while time.monotonic() - started < timeout_seconds:
        readable, _, _ = select.select([descriptor], [], [], 0.05)
        if readable:
            try:
                data = os.read(descriptor, 65536)
            except OSError:
                data = b""
            if data:
                output.extend(data)
        elapsed = time.monotonic() - started
        while resize_index < len(resize_schedule) and elapsed >= resize_schedule[resize_index][0]:
            _, rows, columns = resize_schedule[resize_index]
            set_terminal_size(descriptor, rows, columns)
            resize_index += 1
        while action_index < len(action_schedule) and elapsed >= action_schedule[action_index][0]:
            os.write(descriptor, action_schedule[action_index][1])
            action_index += 1
        waited, status = os.waitpid(pid, os.WNOHANG)
        if waited == pid:
            os.close(descriptor)
            return os.waitstatus_to_exitcode(status), bytes(output)
    os.kill(pid, 9)
    os.waitpid(pid, 0)
    os.close(descriptor)
    raise RuntimeError("collector-backed resumed terminal timed out")


def wait_for_socket(path, process):
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError("collector exited early: " + stdout + stderr)
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise RuntimeError("collector socket was not created")


def exercise_collector_resume(binary, collector_binary):
    with tempfile.TemporaryDirectory(prefix="rescue-resume-collector-") as root:
        runtime_root = os.path.join(root, "runtime")
        report_root = os.path.join(root, "reports")
        os.mkdir(runtime_root, 0o700)
        os.mkdir(report_root, 0o700)
        socket_path = os.path.join(root, "collector.sock")
        environment = os.environ.copy()
        environment["XDG_RUNTIME_DIR"] = runtime_root
        environment["TERM"] = "xterm-256color"
        collector = subprocess.Popen(
            [collector_binary, "--allow-non-root", "--socket", socket_path,
             "--socket-group", "", "--socket-mode", "0600",
             "--idle-exit-ms", "1000"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_for_socket(socket_path, collector)
            arguments = ["--no-config", "--collector", "socket",
                         "--collector-socket", socket_path, "--require-collector",
                         "--allow-unprivileged-collector", "--calibration", "1",
                         "--refresh", "50", "--report-dir", report_root]
            status, output = run_terminal(binary, arguments, [(2.5, b"d")], environment)
            decoded = output.decode("utf-8", errors="replace")
            if status != 0:
                raise RuntimeError("collector-backed watch did not detach cleanly: " + decoded[-1200:])
            match = re.search(r"rescue --resume ([0-9a-f-]{36})", decoded)
            if not match:
                raise RuntimeError("collector-backed detach did not publish a session ID")
            session_id = match.group(1)
            time.sleep(1.3)
            if collector.poll() is not None:
                stdout, stderr = collector.communicate()
                raise RuntimeError(
                    "collector exited while the detached watch lease remained active: " +
                    stdout + stderr)
            status, resumed = run_resumed_terminal_with_resizes(
                binary, session_id, environment)
            resumed_text = resumed.decode("utf-8", errors="replace")
            if status != 0 or "stopped and finalized" not in resumed_text:
                raise RuntimeError("collector-backed watch did not resume/finalize cleanly: " +
                                   resumed_text[-1500:])
            if b"\x1b[?1049h" not in resumed or b"\x1b[H\x1b[2J" not in resumed:
                raise RuntimeError("collector-backed resume did not force a full terminal redraw")
            try:
                stdout, stderr = collector.communicate(timeout=5)
            except subprocess.TimeoutExpired as error:
                raise RuntimeError(
                    "collector did not exit after the watch stopped and finalized") from error
            if collector.returncode != 0 or "idle watch-lease timeout" not in stdout:
                raise RuntimeError(
                    "collector did not complete a clean post-finalization idle exit: " +
                    stdout + stderr)
            if os.path.exists(socket_path):
                raise RuntimeError("self-bound collector socket remained after idle exit")
            sessions = glob.glob(os.path.join(report_root, "rescue-session-*"))
            if len(sessions) != 1:
                raise RuntimeError("collector-backed resume did not preserve one archive session")
            query = subprocess.run(
                [binary, "archive", "query", "--no-config", sessions[0],
                 "--source", "collector", "--limit", "10000"],
                env=environment, text=True, capture_output=True, check=False)
            if query.returncode != 0:
                raise RuntimeError("collector archive query failed: " + query.stderr)
            forbidden = ["Interrupted system call",
                         "Privileged collector unavailable",
                         "Collector unavailable; using direct in-process fallback"]
            found = [value for value in forbidden if value in query.stdout]
            if found:
                raise RuntimeError("resume/resize created false collector failures: " + str(found))
        finally:
            if collector.poll() is None:
                collector.terminate()
                try:
                    collector.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    collector.kill()
                    collector.wait()


def archive_message_count(session_directory, exact_message):
    manifest_path = os.path.join(session_directory, "session.json")
    with open(manifest_path, "r", encoding="utf-8") as source:
        manifest = json.load(source)
    count = 0
    for segment in manifest.get("segment_files", []):
        path = os.path.join(session_directory, segment["file"])
        with gzip.open(path, "rt", encoding="utf-8") as source:
            for line_number, line in enumerate(source):
                record = json.loads(line)
                if line_number == 0 and record.get("format") == "rescue-observation-archive":
                    continue
                if record.get("message") == exact_message:
                    count += 1
    return count


def require_mode(path, expected):
    actual = stat.S_IMODE(os.lstat(path).st_mode)
    if actual != expected:
        raise RuntimeError(f"unsafe mode for {path}: {oct(actual)} != {oct(expected)}")


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit("usage: integration_watch_resume.py RESCUE_BINARY [COLLECTOR_BINARY]")
    binary = os.path.abspath(sys.argv[1])
    collector_binary = os.path.abspath(sys.argv[2]) if len(sys.argv) == 3 else None

    with tempfile.TemporaryDirectory(prefix="rescue-watch-runtime-") as runtime_root, \
         tempfile.TemporaryDirectory(prefix="rescue-watch-report-") as report_root:
        os.chmod(runtime_root, 0o700)
        environment = os.environ.copy()
        environment["XDG_RUNTIME_DIR"] = runtime_root
        environment["TERM"] = "xterm-256color"

        arguments = ["--no-config", "--collector", "direct", "--calibration", "1",
                     "--refresh", "100", "--report-dir", report_root]
        # Everything after the first d is deliberately queued in the same
        # terminal write. A detach is a hard input boundary: none of these
        # report/clear/detach bytes or arrow-key escape sequences may execute
        # while the watch is headless.
        detach_burst = b"dRccddR\x1b[A\x1b[B"
        status, output = run_terminal(binary, arguments, [(3.0, detach_burst)], environment)
        decoded = output.decode("utf-8", errors="replace")
        if status != 0 or "Monitoring continues in the background" not in decoded:
            raise RuntimeError("watch did not detach cleanly: " + decoded[-1000:])
        match = re.search(r"rescue --resume ([0-9a-f-]{36})", decoded)
        if not match:
            raise RuntimeError("detachment output did not include the watch session ID")
        session_id = match.group(1)

        runtime_directory = os.path.join(runtime_root, "rescue")
        descriptor_path = os.path.join(runtime_directory, f"watch-{session_id}.json")
        socket_path = os.path.join(runtime_directory, f"watch-{session_id}.sock")
        require_mode(runtime_directory, 0o700)
        require_mode(descriptor_path, 0o600)
        require_mode(socket_path, 0o600)
        with open(descriptor_path, "r", encoding="utf-8") as source:
            descriptor = json.load(source)
        if descriptor["session_id"] != session_id or descriptor["attached"]:
            raise RuntimeError("detached watch descriptor is inconsistent")
        if descriptor["rescue_version"] != "0.7.18":
            raise RuntimeError("watch descriptor version is incorrect")
        if not os.path.isdir(descriptor["archive_directory"]):
            raise RuntimeError("watch descriptor did not publish its archive directory")
        os.kill(int(descriptor["engine_pid"]), 0)
        os.kill(int(descriptor["broker_pid"]), 0)

        listed = subprocess.run([binary, "--resume"], env=environment,
                                text=True, capture_output=True, check=False)
        if listed.returncode != 0 or session_id not in listed.stdout or "detached" not in listed.stdout:
            raise RuntimeError("--resume did not list the detached session: " + listed.stderr)

        doctor = subprocess.run([binary, "doctor", "--no-config", "--collector", "direct"],
                                env=environment, text=True, capture_output=True, check=False)
        if doctor.returncode not in (0, 2) or session_id not in doctor.stdout or                 "persistent watch sessions" not in doctor.stdout:
            raise RuntimeError("Doctor did not report the detached persistent watch: " +
                               doctor.stdout + doctor.stderr)

        fixture = os.path.join("/tmp", "rescue-resume-fixture-" + uuid.uuid4().hex)
        with open(fixture, "w", encoding="utf-8") as output_file:
            output_file.write("#!/bin/sh\nexit 0\n")
        os.chmod(fixture, 0o700)
        time.sleep(1.5)
        os.unlink(fixture)
        time.sleep(1.0)

        status, resumed_output = run_terminal(
            binary, ["--resume", session_id],
            [(2.0, b"R"), (4.0, b"q"), (4.5, b"s")], environment)
        resumed_text = resumed_output.decode("utf-8", errors="replace")
        if status != 0 or "stopped and finalized" not in resumed_text:
            raise RuntimeError("resumed watch did not stop cleanly: " + resumed_text[-1500:])
        if b"\x1b[?1049h" not in resumed_output or b"\x1b[H\x1b[2J" not in resumed_output:
            raise RuntimeError("resumed terminal did not receive a full ncurses reinitialization/redraw")

        reports = glob.glob(os.path.join(report_root, "rescue-report-*.html"))
        if len(reports) != 1:
            raise RuntimeError("resumed watch did not produce exactly one report")
        evidence_index = reports[0] + ".evidence.index.json"
        if not os.path.isfile(evidence_index):
            raise RuntimeError("resumed watch did not produce a segmented evidence index")
        evidence_verified = subprocess.run(
            [binary, "evidence", "verify-index", evidence_index],
            env=environment, text=True, capture_output=True, check=False)
        if evidence_verified.returncode != 0 or \
                "UNSIGNED/INTERNALLY VALID INDEX" not in evidence_verified.stdout:
            raise RuntimeError("resumed watch evidence index did not verify: " +
                               evidence_verified.stdout + evidence_verified.stderr)
        with open(reports[0], "r", encoding="utf-8") as report_file:
            report_text = report_file.read()
        if session_id not in report_text or "Persistent watch session" not in report_text or                 "detachable and resumable" not in report_text:
            raise RuntimeError("report did not bind the persistent watch identity and lifecycle")
        session_directories = glob.glob(os.path.join(report_root, "rescue-session-*"))
        if len(session_directories) != 1:
            raise RuntimeError("resumed watch did not preserve one archive session")
        session_directory = session_directories[0]
        with open(os.path.join(session_directory, "session.json"), "r", encoding="utf-8") as source:
            manifest = json.load(source)
        if manifest.get("state") != "finalized" or manifest.get("records", 0) < 10:
            raise RuntimeError("resumed archive did not finalize with retained observations")

        detach_message = "Terminal UI detached; persistent watch continues"
        report_message = "Operator requested HTML report: " + reports[0]
        clear_message = "Observation history cleared by operator"
        if archive_message_count(session_directory, detach_message) != 1:
            raise RuntimeError("queued detach burst crossed the detached input boundary")
        if archive_message_count(session_directory, report_message) != 1:
            raise RuntimeError("queued report input executed after detachment")
        if archive_message_count(session_directory, clear_message) != 0:
            raise RuntimeError("queued clear-history input executed after detachment")

        verified = subprocess.run([binary, "archive", "verify", "--no-config", session_directory],
                                  env=environment, text=True, capture_output=True, check=False)
        if verified.returncode != 0 or "Archive verification passed" not in verified.stdout:
            raise RuntimeError("resumed archive verification failed: " + verified.stderr)

        queried = subprocess.run([binary, "archive", "query", "--no-config", session_directory,
                                  "--source", "filesystem", "--limit", "1000"],
                                 env=environment, text=True, capture_output=True, check=False)
        if queried.returncode != 0 or os.path.basename(fixture) not in queried.stdout:
            raise RuntimeError("activity performed while detached was not retained in the session archive")

        after = subprocess.run([binary, "--resume"], env=environment,
                               text=True, capture_output=True, check=False)
        if after.returncode != 0 or "No active Rescue watch" not in after.stdout:
            raise RuntimeError("finalized watch remained resumable")
        rejected = subprocess.run([binary, "--resume", session_id], env=environment,
                                  text=True, capture_output=True, check=False)
        if rejected.returncode == 0 or "no active Rescue watch matches" not in rejected.stderr:
            raise RuntimeError("resume unexpectedly accepted a finalized session")

        # A terminal/client crash must detach only the UI, not terminate the watch engine.
        crash_reports = os.path.join(report_root, "terminal-loss")
        os.mkdir(crash_reports)
        crash_arguments = ["--no-config", "--collector", "direct", "--calibration", "1",
                           "--refresh", "100", "--report-dir", crash_reports]
        start_then_kill_terminal_client(binary, crash_arguments, environment)
        crashed = subprocess.run([binary, "--resume"], env=environment,
                                 text=True, capture_output=True, check=False)
        crash_match = re.search(r"([0-9a-f-]{36}).*detached", crashed.stdout)
        if crashed.returncode != 0 or not crash_match:
            raise RuntimeError("terminal loss did not leave a detached resumable watch: " +
                               crashed.stdout + crashed.stderr)
        crash_session_id = crash_match.group(1)
        status, crash_resume_output = run_terminal(
            binary, ["--resume", crash_session_id],
            [(2.0, b"q"), (2.5, b"s")], environment)
        if status != 0 or "stopped and finalized" not in                 crash_resume_output.decode("utf-8", errors="replace"):
            raise RuntimeError("terminal-loss watch could not be resumed and finalized")

    if collector_binary is not None:
        exercise_collector_resume(binary, collector_binary)

    print("Persistent watch detach/resume integration passed.")


if __name__ == "__main__":
    main()
