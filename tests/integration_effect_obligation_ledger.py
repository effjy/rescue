#!/usr/bin/env python3
"""Live Effect Obligation Ledger v1 observer-only contract regression."""

from __future__ import annotations

import glob
import json
import os
import pty
import select
import signal
import socket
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


def run_watch(binary: str, arguments: list[str], report_dir: str) -> tuple[str, str]:
    pid, fd = pty.fork()
    if pid == 0:
        environment = dict(os.environ)
        environment.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], environment)

    output = bytearray()
    started = time.monotonic()
    sent_report = False
    sent_stop = False
    status = None
    try:
        while time.monotonic() - started < 20.0:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            elapsed = time.monotonic() - started
            if elapsed >= 8.0 and not sent_report:
                os.write(fd, b"R")
                sent_report = True
            if elapsed >= 10.0 and sent_report and not sent_stop:
                os.write(fd, b"qs")
                sent_stop = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, signal.SIGTERM)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("effect-obligation watch timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Rescue did not exit cleanly: " + output.decode(errors="replace"))
    reports = glob.glob(os.path.join(report_dir, "rescue-report-*.html"))
    sessions = glob.glob(os.path.join(report_dir, "rescue-session-*"))
    if len(reports) != 1 or len(sessions) != 1:
        raise RuntimeError(f"expected one report/session, got reports={len(reports)} sessions={len(sessions)}")
    return reports[0], sessions[0]


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    collector: subprocess.Popen[str] | None = None
    listener: socket.socket | None = None
    client: socket.socket | None = None
    accepted: socket.socket | None = None
    try:
        # Deterministic, harmless loopback socket fixture. Keeping all three descriptors
        # in this process gives RESCUE a stable /proc FD owner plus sock_diag object to
        # reconcile without depending on ambient host network traffic.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        fixture_inodes = {str(os.fstat(sock.fileno()).st_ino)
                          for sock in (listener, client, accepted)}

        with tempfile.TemporaryDirectory(prefix="rescue-effect-obligation-") as root:
            socket_path = os.path.join(root, "collector.sock")
            report_dir = os.path.join(root, "reports")
            os.mkdir(report_dir)
            collector = subprocess.Popen(
                [collector_binary, "--allow-non-root", "--socket", socket_path,
                 "--socket-group", "", "--socket-mode", "0600"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            wait_for_socket(socket_path, collector)
            report_path, session = run_watch(
                rescue,
                ["--no-config", "--calibration", "1", "--refresh", "50",
                 "--report-dir", report_dir, "--collector", "socket",
                 "--collector-socket", socket_path, "--require-collector",
                 "--allow-unprivileged-collector"],
                report_dir,
            )
            report = open(report_path, "r", encoding="utf-8").read()
            for required in [
                "Effect Obligation Ledger v1",
                "effect-obligation-ledger-v1",
                "unexplainedness-not-malware-probability",
                "malware_probability=not_claimed",
                "authorization_state=not_implemented",
                "automatic_enforcement=none",
                "network-socket",
            ]:
                if required not in report:
                    raise RuntimeError("report missing effect-obligation contract: " + required)

            queried = subprocess.run(
                [rescue, "archive", "query", "--no-config", session,
                 "--source", "effect-obligation", "--limit", "2000"],
                text=True, capture_output=True,
            )
            if queried.returncode != 0:
                raise RuntimeError("effect-obligation archive query failed: " + queried.stderr)
            records = [json.loads(line) for line in queried.stdout.splitlines()
                       if line.strip().startswith("{")]
            if not records:
                raise RuntimeError("no effect-obligation transitions were archived")

            network_seen = False
            ownership_satisfied_seen = False
            object_bound_path_seen = False
            object_degraded_path_seen = False
            for record in records:
                attributes = record.get("attributes", {})
                if attributes.get("effect_obligation_model") != "effect-obligation-ledger-v1":
                    raise RuntimeError("effect-obligation model drifted in archive")
                if attributes.get("effect_debt_interpretation") != \
                        "unexplainedness-not-malware-probability":
                    raise RuntimeError("effect-debt interpretation drifted in archive")
                if attributes.get("malware_probability") != "not_claimed":
                    raise RuntimeError("effect debt was converted into malware probability")
                if attributes.get("entity_guilt") != "not_claimed":
                    raise RuntimeError("effect debt was converted into entity guilt")
                if attributes.get("authorization_state") != "not_implemented":
                    raise RuntimeError("observer ledger unexpectedly claims authorization")
                if attributes.get("automatic_enforcement") != "none":
                    raise RuntimeError("observer ledger unexpectedly claims enforcement")
                if attributes.get("domain") not in {"network-socket", "network-listener"}:
                    continue
                # Only the live socket/owner relation for our loopback fixture
                # has this invariant. Unexpected listeners and retired records
                # have separate obligations even if their owner is known.
                if attributes.get("effect_class") != "socket-object-and-owner-identity" or \
                        attributes.get("current") != "true":
                    continue
                key = attributes.get("effect_key", "").split("|", 3)
                if len(key) != 4 or key[1] not in fixture_inodes:
                    continue
                network_seen = True
                ownership_state = attributes.get("facet_socket-ownership_state")
                object_state = attributes.get("facet_socket-object-identity_state")
                obligation_state = attributes.get("obligation_state")
                if ownership_state == "satisfied":
                    ownership_satisfied_seen = True
                    if object_state == "satisfied":
                        object_bound_path_seen = True
                        if obligation_state != "reconciled":
                            raise RuntimeError("bound object + coherent ownership did not reconcile")
                    elif object_state in {"indeterminate", "unsupported"}:
                        object_degraded_path_seen = True
                        if obligation_state != "suspended":
                            raise RuntimeError("degraded socket-object coverage was not fail-closed suspended")

            if not network_seen:
                raise RuntimeError("loopback fixture never produced a network effect obligation")
            if not ownership_satisfied_seen:
                raise RuntimeError("loopback fixture never produced coherent exact socket ownership")
            if not object_bound_path_seen and not object_degraded_path_seen:
                raise RuntimeError("network fixture exercised neither bound nor explicit degraded socket-object path")

    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"Effect Obligation Ledger integration failed: {error}", file=sys.stderr)
        return 1
    finally:
        for handle in (accepted, client, listener):
            if handle is not None:
                try:
                    handle.close()
                except OSError:
                    pass
        if collector is not None and collector.poll() is None:
            collector.send_signal(signal.SIGTERM)
            try:
                collector.wait(timeout=3)
            except subprocess.TimeoutExpired:
                collector.kill()
                collector.wait()

    print("Effect Obligation Ledger live observer-only integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
