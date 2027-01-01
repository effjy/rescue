#!/usr/bin/env python3
"""Field-shaped Bounded Negative Claim Envelope prerequisite-gating regression."""

from __future__ import annotations

import glob
import json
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


def run_watch(binary: str, arguments: list[str], report_dir: str) -> tuple[str, str]:
    pid, fd = pty.fork()
    if pid == 0:
        environment = dict(os.environ)
        environment.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], environment)

    output = bytearray()
    started = time.monotonic()
    sent_k = False
    sent_f = False
    sent_report = False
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
            if elapsed >= 2.0 and not sent_k:
                os.write(fd, b"K")
                sent_k = True
            if elapsed >= 7.5 and not sent_f:
                os.write(fd, b"F")
                sent_f = True
            if elapsed >= 11.0 and not sent_report:
                os.write(fd, b"R")
                sent_report = True
            if elapsed >= 13.0 and sent_report and not sent_stop:
                os.write(fd, b"qs")
                sent_stop = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, signal.SIGTERM)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("bounded-negative-claim watch timed out")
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
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-bounded-negative-claim-") as root:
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
                "Bounded Negative Claim Envelope v1",
                "persistence-change-absence-v1",
                "executable-memory-principal-divergence-absence-v1",
                "socket-ownership-identity-conflict-absence-v1",
                "host_cleanliness_probability=not_claimed",
            ]:
                if required not in report:
                    raise RuntimeError("report missing bounded negative claim contract: " + required)

            queried = subprocess.run(
                [rescue, "archive", "query", "--no-config", session,
                 "--source", "bounded-negative-claim", "--limit", "1000"],
                text=True, capture_output=True,
            )
            if queried.returncode != 0:
                raise RuntimeError("bounded negative claim archive query failed: " + queried.stderr)
            records = [json.loads(line) for line in queried.stdout.splitlines()
                       if line.strip().startswith("{")]
            if not records:
                raise RuntimeError("no bounded negative claim transition records were archived")

            persistence_challenge_satisfied = False
            socket_challenge_satisfied = False
            for record in records:
                attributes = record.get("attributes", {})
                if attributes.get("bounded_negative_claim_model") != "bounded-negative-claim-envelope-v1":
                    raise RuntimeError("bounded negative claim model drifted in archive")
                if attributes.get("positive_evidence_count_interpretation") != \
                        "transition-events-plus-current-positive-relations-not-unique-entities":
                    raise RuntimeError("bounded negative claim positive-evidence count interpretation drifted")
                if attributes.get("host_cleanliness_probability") != "not_claimed":
                    raise RuntimeError("bounded negative claim emitted a host-clean probability")
                if attributes.get("entity_suspicion_from_observation_degradation") != "none":
                    raise RuntimeError("observation degradation was converted into entity suspicion")
                claim_id = attributes.get("claim_id")
                challenge_state = attributes.get("facet_challenge_state")
                if claim_id == "persistence-change-absence-v1" and challenge_state == "satisfied":
                    persistence_challenge_satisfied = True
                if claim_id == "socket-ownership-identity-conflict-absence-v1" and challenge_state == "satisfied":
                    socket_challenge_satisfied = True

            if not persistence_challenge_satisfied:
                raise RuntimeError("F challenge never satisfied the persistence claim challenge facet")
            if not socket_challenge_satisfied:
                raise RuntimeError("K challenge never satisfied the socket claim challenge facet")

            coverage_query = subprocess.run(
                [rescue, "archive", "query", "--no-config", session,
                 "--source", "persistence-surface-coverage", "--limit", "1000"],
                text=True, capture_output=True,
            )
            if coverage_query.returncode != 0:
                raise RuntimeError("persistence coverage archive query failed: " + coverage_query.stderr)
            coverage_records = [json.loads(line) for line in coverage_query.stdout.splitlines()
                                if line.strip().startswith("{")]
            checkpoints = [r for r in coverage_records
                           if r.get("attributes", {}).get("persistence_surface_coverage_checkpoint") == "true"]
            if not checkpoints:
                raise RuntimeError("no persistence surface coverage checkpoint archived")
            final_coverage = checkpoints[-1].get("attributes", {})
            persistence_records = [r for r in records
                                   if r.get("attributes", {}).get("claim_id") == "persistence-change-absence-v1"]
            if not persistence_records:
                raise RuntimeError("no persistence bounded-negative-claim transition archived")
            final_persistence = persistence_records[-1].get("attributes", {})
            expected_inventory = final_coverage.get("inventory_coverage_complete")
            expected_watcher = final_coverage.get("watcher_coverage_complete")
            reason = final_persistence.get("facet_coverage_reason", "")
            if f"inventory_complete={expected_inventory}" not in reason:
                raise RuntimeError("persistence BNC inventory coverage is stale vs coverage ledger")
            if f"watcher_complete={expected_watcher}" not in reason:
                raise RuntimeError("persistence BNC watcher coverage is stale vs coverage ledger")

    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(f"Bounded Negative Claim Envelope integration failed: {error}", file=sys.stderr)
        return 1
    finally:
        if collector is not None and collector.poll() is None:
            collector.send_signal(signal.SIGTERM)
            try:
                collector.wait(timeout=3)
            except subprocess.TimeoutExpired:
                collector.kill()
                collector.wait()

    print("Bounded Negative Claim Envelope live prerequisite-gating integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
