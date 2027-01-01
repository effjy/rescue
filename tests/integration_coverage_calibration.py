#!/usr/bin/env python3
"""Live tmpfs filesystem challenge and per-template robust calibration integration."""

from __future__ import annotations

import gzip
import json
import os
import pty
import re
import select
import subprocess
import sys
import tempfile
import time


def run_watch(binary: str, config: str) -> str:
    pid, fd = pty.fork()
    if pid == 0:
        env = dict(os.environ)
        env.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, "--config", config, "--collector", "direct"], env)

    output = bytearray()
    start = time.monotonic()
    send_times = [1.6, 2.4, 3.2]
    sent = 0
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
            if sent < len(send_times) and now - start >= send_times[sent]:
                os.write(fd, b"F")
                sent += 1
            if sent == len(send_times) and not stop_sent and now - start >= 5.2:
                os.write(fd, b"qs")
                stop_sent = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, 15)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("filesystem calibration watch timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    text = output.decode(errors="replace")
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("filesystem calibration watch did not exit cleanly:\n" + text)
    marker = "Observation archive: "
    position = text.rfind(marker)
    if position < 0:
        raise RuntimeError("watch output did not disclose finalized archive path:\n" + text)
    return text[position + len(marker):].splitlines()[0].strip().replace("\r", "")


def archive_rows(session: str) -> list[dict]:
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
                values.append(json.loads(line))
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
        raise SystemExit("usage: integration_coverage_calibration.py RESCUE_BINARY")
    binary = os.path.abspath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="rescue-filesystem-calibration-") as root:
        config = os.path.join(root, "coverage.conf")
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
directory = "{report_root}"

[archive]
enabled = true
directory = "{archive_root}"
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
challenge_max_per_watch = 4
""")

        session = run_watch(binary, config)
        if not os.path.isdir(session):
            raise RuntimeError("finalized filesystem calibration archive does not exist: " + session)
        rows = archive_rows(session)
        challenge_rows = [row for row in rows if row.get("source") == "coverage-challenge"]
        issued = [row for row in challenge_rows
                  if row.get("attributes", {}).get("challenge_phase") == "issued"
                  and row.get("attributes", {}).get("challenge_template") == "tmpfs-file-lifecycle-v1"]
        results = [row for row in challenge_rows
                   if row.get("attributes", {}).get("challenge_phase") == "result"
                   and row.get("attributes", {}).get("challenge_template") == "tmpfs-file-lifecycle-v1"]
        if len(issued) != 3 or len(results) != 3:
            raise RuntimeError(f"expected 3 tmpfs issued/result pairs, got {len(issued)}/{len(results)}")

        ids = {row["attributes"]["challenge_id"] for row in issued}
        if ids != {row["attributes"]["challenge_id"] for row in results}:
            raise RuntimeError("tmpfs challenge result identifiers did not match issuances")
        for row in results:
            attrs = row["attributes"]
            required = {
                "challenge_status": "success",
                "filesystem_generated": "true",
                "filesystem_observed": "true",
                "filesystem_create_observed": "true",
                "filesystem_write_observed": "true",
                "filesystem_rename_observed": "true",
                "filesystem_remove_observed": "true",
                "cleanup_result": "clean",
                "entity_suspicion": "none",
            }
            mismatched = {key: (attrs.get(key), value) for key, value in required.items()
                          if attrs.get(key) != value}
            if mismatched:
                raise RuntimeError("tmpfs challenge did not complete cleanly: " + repr(mismatched))
            for key in ("filesystem_original_path", "filesystem_final_path"):
                path = attrs.get(key, "")
                if not path.startswith("/dev/shm/.rescue-coverage-"):
                    raise RuntimeError("unexpected tmpfs challenge path: " + path)
                if os.path.exists(path):
                    raise RuntimeError("tmpfs challenge left residue behind: " + path)

        synthetic_filesystem = [row for row in rows
                                if row.get("source") == "filesystem"
                                and row.get("attributes", {}).get("coverage_challenge_telemetry") == "true"
                                and row.get("attributes", {}).get("coverage_challenge_template") ==
                                "tmpfs-file-lifecycle-v1"]
        if len(synthetic_filesystem) < 12:
            raise RuntimeError(
                f"expected at least 12 tagged lifecycle observations for 3 challenges, got {len(synthetic_filesystem)}")

        ledger = run([binary, "coverage", "--no-config", session])
        required_text = [
            "filesystem-watch",
            "template=tmpfs-file-lifecycle-v1",
            "issued=3 completed=3 success=3",
            "filesystem-watch samples=3",
            "calibrated-grace=",
        ]
        missing = [value for value in required_text if value not in ledger]
        if missing:
            raise RuntimeError("Coverage Ledger omitted filesystem calibration details: " +
                               repr(missing) + "\n" + ledger)
        if "filesystem-watch samples=3" in ledger and "collecting (minimum 3 clean samples)" in \
                next((line for line in ledger.splitlines()
                      if "filesystem-watch samples=3" in line), ""):
            raise RuntimeError("three clean samples did not produce a calibrated grace window")
        match = re.search(r"filesystem-watch samples=3 rejected=0 median/MAD=(\d+)/(\d+) ms calibrated-grace=(\d+) ms", ledger)
        if not match:
            raise RuntimeError("could not parse robust filesystem calibration line:\n" + ledger)
        median, mad, grace = map(int, match.groups())
        if grace < median or grace > 60000 or mad < 0:
            raise RuntimeError("reported filesystem grace is outside documented bounds")

    print("Tmpfs filesystem coverage challenge and robust calibration integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
