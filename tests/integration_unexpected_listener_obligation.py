#!/usr/bin/env python3
"""Live Rescue 0.7.7 Unexpected Listener Explanation Obligation v1 regression."""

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


def run_watch(binary: str, arguments: list[str], report_dir: str) -> tuple[str, str, str]:
    pid, fd = pty.fork()
    if pid == 0:
        environment = dict(os.environ)
        environment.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], environment)

    output = bytearray()
    started = time.monotonic()
    listener: socket.socket | None = None
    listener_key = ""
    sent_report = False
    closed_listener = False
    sent_stop = False
    status = None
    try:
        while time.monotonic() - started < 24.0:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            elapsed = time.monotonic() - started

            # Calibration is one second. Open the harmless loopback listener only after
            # calibration and after the first normal socket-scan opportunity so the
            # listener cannot be learned into the approved runtime baseline.
            if elapsed >= 2.5 and listener is None and not closed_listener:
                listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener_key = f"tcp4 127.0.0.1:{listener.getsockname()[1]}"

            # The listener grace window is five seconds. By 10.5 seconds the outside-
            # baseline source should have had ample time to enter debt when the current
            # socket-object/ownership witnesses are evaluable. Capture that report first.
            if elapsed >= 10.5 and listener is not None and not sent_report:
                os.write(fd, b"R")
                sent_report = True

            # Then close the exact source effect. A later socket scan should explicitly
            # resolve the soft obligation without claiming that its prior origin was benign.
            if elapsed >= 11.5 and listener is not None and sent_report:
                listener.close()
                listener = None
                closed_listener = True

            if elapsed >= 15.0 and sent_report and closed_listener and not sent_stop:
                os.write(fd, b"qs")
                sent_stop = True

            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break

        if status is None:
            os.kill(pid, signal.SIGTERM)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("unexpected-listener watch timed out")
    finally:
        if listener is not None:
            listener.close()
        try:
            os.close(fd)
        except OSError:
            pass

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Rescue did not exit cleanly: " + output.decode(errors="replace"))
    if not listener_key:
        raise RuntimeError("loopback listener fixture was never created")

    reports = glob.glob(os.path.join(report_dir, "rescue-report-*.html"))
    sessions = glob.glob(os.path.join(report_dir, "rescue-session-*"))
    if len(reports) != 1 or len(sessions) != 1:
        raise RuntimeError(
            f"expected one report/session, got reports={len(reports)} sessions={len(sessions)}"
        )
    return reports[0], sessions[0], listener_key


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    collector: subprocess.Popen[str] | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-unexpected-listener-") as root:
            socket_path = os.path.join(root, "collector.sock")
            report_dir = os.path.join(root, "reports")
            os.mkdir(report_dir)
            collector = subprocess.Popen(
                [collector_binary, "--allow-non-root", "--socket", socket_path,
                 "--socket-group", "", "--socket-mode", "0600"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            wait_for_socket(socket_path, collector)
            report_path, session, listener_key = run_watch(
                rescue,
                ["--no-config", "--calibration", "1", "--refresh", "50",
                 "--report-dir", report_dir, "--collector", "socket",
                 "--collector-socket", socket_path, "--require-collector",
                 "--allow-unprivileged-collector"],
                report_dir,
            )

            report = open(report_path, "r", encoding="utf-8").read()
            required_report = [
                "Effect Obligation Ledger v1",
                "unexpected-listener-outside-baseline",
                "listener-baseline-expectation",
                "unexplainedness-not-malware-probability",
                "malware_probability=not_claimed",
                "authorization_state=not_implemented",
                "automatic_enforcement=none",
            ]
            for required in required_report:
                if required not in report:
                    raise RuntimeError("report missing unexpected-listener contract: " + required)

            queried = subprocess.run(
                [rescue, "archive", "query", "--no-config", session,
                 "--source", "effect-obligation", "--limit", "3000"],
                text=True, capture_output=True,
            )
            if queried.returncode != 0:
                raise RuntimeError("unexpected-listener archive query failed: " + queried.stderr)
            records = [json.loads(line) for line in queried.stdout.splitlines()
                       if line.strip().startswith("{")]
            listener_records = []
            for record in records:
                attributes = record.get("attributes", {})
                if attributes.get("effect_class") != "unexpected-listener-outside-baseline":
                    continue
                if attributes.get("effect_key") != "listener:" + listener_key:
                    continue
                listener_records.append(attributes)
                if attributes.get("effect_debt_interpretation") != \
                        "unexplainedness-not-malware-probability":
                    raise RuntimeError("unexpected-listener debt interpretation drifted")
                if attributes.get("malware_probability") != "not_claimed":
                    raise RuntimeError("unexpected listener was converted into malware probability")
                if attributes.get("entity_guilt") != "not_claimed":
                    raise RuntimeError("unexpected listener was converted into entity guilt")
                if attributes.get("authorization_state") != "not_implemented":
                    raise RuntimeError("unexpected listener unexpectedly claims authorization")
                if attributes.get("automatic_enforcement") != "none":
                    raise RuntimeError("unexpected listener unexpectedly claims enforcement")
                if attributes.get("facet_listener-baseline-expectation_state") != "failed":
                    raise RuntimeError("unexpected listener lost its failed baseline-expectation facet")

            if not listener_records:
                observed = [record.get("attributes", {}).get("effect_key", "") for record in records
                            if record.get("attributes", {}).get("effect_class") ==
                            "unexpected-listener-outside-baseline"]
                raise RuntimeError(
                    "no exact fixture unexpected-listener transition was archived; "
                    f"expected=listener:{listener_key}; observed={observed[:20]}"
                )

            states = {attributes.get("obligation_state") for attributes in listener_records}
            if "suspended" in states:
                # Fail-closed observer environments may lack stable sock_diag identity.
                # In that case the feature must suspend, never manufacture debt.
                for attributes in listener_records:
                    if attributes.get("obligation_state") == "suspended" and \
                            attributes.get("debt_active") != "false":
                        raise RuntimeError("degraded unexpected listener manufactured debt")
            else:
                if "grace" not in states:
                    raise RuntimeError("evaluable unexpected listener never entered grace")
                if "unresolved-debt" not in states:
                    raise RuntimeError("evaluable unexpected listener never entered debt")
                debt_records = [a for a in listener_records
                                if a.get("obligation_state") == "unresolved-debt"]
                if not any(a.get("debt_active") == "true" and
                           a.get("debt_class") == "soft" for a in debt_records):
                    raise RuntimeError("unexpected listener debt was not soft unexplainedness debt")
                if "reconciled" not in states:
                    raise RuntimeError("closed unexpected listener did not emit explicit soft resolution")
                reconciled = [a for a in listener_records
                              if a.get("obligation_state") == "reconciled"]
                if not any(a.get("current") == "false" and
                           a.get("debt_active") == "false" for a in reconciled):
                    raise RuntimeError("unexpected listener resolution did not close retained soft debt")

    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"Unexpected Listener Explanation Obligation integration failed: {error}", file=sys.stderr)
        return 1
    finally:
        if collector is not None and collector.poll() is None:
            collector.send_signal(signal.SIGTERM)
            try:
                collector.wait(timeout=3)
            except subprocess.TimeoutExpired:
                collector.kill()
                collector.wait()

    print("Unexpected Listener Explanation Obligation live integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
