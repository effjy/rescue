#!/usr/bin/env python3
"""Live unprivileged Active Coverage Challenge integration."""

from __future__ import annotations

import gzip
import json
import os
import pty
import select
import subprocess
import sys
import tempfile
import time


def run_watch(binary: str, config: str) -> tuple[str, bytes]:
    pid, fd = pty.fork()
    if pid == 0:
        env = dict(os.environ)
        env.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, "--config", config, "--collector", "direct"], env)

    output = bytearray()
    start = time.monotonic()
    challenge_sent = False
    stop_sent = False
    status = None
    deadline = start + 15.0
    try:
        while time.monotonic() < deadline:
            now = time.monotonic()
            readable, _, _ = select.select([fd], [], [], 0.05)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            if not challenge_sent and now - start >= 1.6:
                os.write(fd, b"K")
                challenge_sent = True
            if challenge_sent and not stop_sent and now - start >= 6.5:
                os.write(fd, b"qs")
                stop_sent = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, 15)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("coverage-challenge watch timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("coverage-challenge watch did not exit cleanly:\n" +
                           output.decode(errors="replace"))
    text = output.decode(errors="replace")
    marker = "Observation archive: "
    position = text.rfind(marker)
    if position < 0:
        raise RuntimeError("watch output did not disclose finalized archive path:\n" + text)
    archive = text[position + len(marker):].splitlines()[0].strip().replace("\r", "")
    return archive, bytes(output)


def archived_challenges(session: str) -> list[dict]:
    values: list[dict] = []
    for name in sorted(os.listdir(session)):
        if not name.startswith("events-") or not name.endswith(".jsonl.gz"):
            continue
        with gzip.open(os.path.join(session, name), "rt", encoding="utf-8") as stream:
            first = True
            for line in stream:
                if first:
                    first = False
                    continue
                row = json.loads(line)
                if row.get("source") == "coverage-challenge":
                    values.append(row)
    return values


def run(args: list[str]) -> str:
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result.stdout


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit("usage: integration_coverage_challenge.py RESCUE_BINARY")
    binary = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="rescue-challenge-integration-") as root:
        config = os.path.join(root, "challenge.conf")
        archive_root = os.path.join(root, "archives")
        report_root = os.path.join(root, "reports")
        os.mkdir(archive_root)
        os.mkdir(report_root)
        with open(config, "w", encoding="utf-8") as stream:
            stream.write(f"""
[monitor]
calibration_seconds = 1
refresh_ms = 50
process_scan_ms = 250
socket_scan_ms = 250
integrity_scan_ms = 5000
mismatch_scan_ms = 5000
metrics_scan_ms = 1000

[reports]
directory = \"{report_root}\"

[archive]
enabled = true
directory = \"{archive_root}\"
segment_bytes = 1048576
segment_seconds = 60
max_bytes = 67108864
compression_level = 4
flush_records = 8

[coverage]
active_challenges = false
challenge_interval_seconds = 60
challenge_jitter_seconds = 0
challenge_lifetime_ms = 2500
challenge_deadline_ms = 6000
challenge_max_per_watch = 2
""")

        session, _ = run_watch(binary, config)
        if not os.path.isdir(session):
            raise RuntimeError("finalized challenge archive does not exist: " + session)
        rows = archived_challenges(session)
        issued = [row for row in rows if row.get("attributes", {}).get("challenge_phase") == "issued"]
        results = [row for row in rows if row.get("attributes", {}).get("challenge_phase") == "result"]
        if len(issued) != 1 or len(results) != 1:
            raise RuntimeError(f"expected exactly one issued/result challenge pair, got {len(issued)}/{len(results)}")
        issue_attrs = issued[0]["attributes"]
        result_attrs = results[0]["attributes"]
        if issue_attrs.get("challenge_id") != result_attrs.get("challenge_id"):
            raise RuntimeError("challenge result did not link to issued identifier")
        if result_attrs.get("entity_suspicion") != "none":
            raise RuntimeError("challenge result was not explicitly separated from entity suspicion")
        if result_attrs.get("process_generated") != "true" or result_attrs.get("network_generated") != "true":
            raise RuntimeError("live challenge did not successfully generate both known-good paths")
        if result_attrs.get("process_observed") != "true" or result_attrs.get("network_observed") != "true":
            raise RuntimeError("live challenge did not observe both generated paths")
        if result_attrs.get("challenge_status") not in {"success", "success-with-cleanup-issue"}:
            raise RuntimeError("live challenge did not finish successfully: " + str(result_attrs))

        ledger = run([binary, "coverage", "--no-config", session])
        required = ["Active Coverage Challenges:", "issued=1", "completed=1", "success=1",
                    issue_attrs["challenge_id"], "process=observed", "network=observed"]
        missing = [value for value in required if value not in ledger]
        if missing:
            raise RuntimeError("Coverage Ledger did not expose live challenge calibration: " +
                               repr(missing) + "\n" + ledger)
        if "entity" in ledger.lower() and "suspicion" in ledger.lower():
            # Notes may describe separation; that's okay. This branch is intentionally
            # non-failing so the output can remain explanatory.
            pass

    print("Active Coverage Challenge live integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
