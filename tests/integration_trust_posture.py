#!/usr/bin/env python3
import gzip
import json
import os
import pty
import select
import shutil
import subprocess
import sys
import tempfile
import time


def run(args):
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout



def run_live_watch(binary: str, config: str) -> str:
    pid, fd = pty.fork()
    if pid == 0:
        env = dict(os.environ)
        env.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, "--config", config, "--collector", "direct"], env)
    output = bytearray()
    start = time.monotonic()
    stop_sent = False
    status = None
    deadline = start + 12.0
    try:
        while time.monotonic() < deadline:
            now = time.monotonic()
            readable, _, _ = select.select([fd], [], [], 0.05)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            if not stop_sent and now - start >= 2.5:
                os.write(fd, b"qs")
                stop_sent = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, 15)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("Trust Posture live watch timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    text = output.decode(errors="replace")
    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Trust Posture live watch did not exit cleanly:\n" + text)
    marker = "Observation archive: "
    position = text.rfind(marker)
    if position < 0:
        raise RuntimeError("Trust Posture live watch did not disclose archive path:\n" + text)
    return text[position + len(marker):].splitlines()[0].strip().replace("\r", "")


def archived_posture_rows(session: str) -> list[dict]:
    rows = []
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
                if row.get("source") == "trust-posture":
                    rows.append(row)
    return rows


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: integration_trust_posture.py RESCUE_BINARY TRUST_POSTURE_TEST_BINARY")
    rescue = os.path.abspath(sys.argv[1])
    fixture = os.path.abspath(sys.argv[2])
    emitted = run([fixture, "--emit-cli-fixture"])
    session = None
    for line in emitted.splitlines():
        if line.startswith("TRUST="):
            session = line.split("=", 1)[1]
            break
    if not session:
        raise RuntimeError("trust posture helper did not emit a finalized archive: " + emitted)
    root = os.path.dirname(session)
    try:
        output = run([rescue, "posture", "--no-config", session])
        required = [
            "Trust Posture / Sensor Epoch v1",
            "Archive producer: Rescue 0.4.5",
            "Recorded posture snapshot: yes",
            "Boot ID: aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "watch-archive-start",
            "coverage-process-identity",
            "coverage-network",
            "coverage-filesystem-watch",
            "challenge-process-network",
            "session=collector-cli",
            "kernel_taint [observed] value=0",
            "secure_boot [unknown]",
            "rescue_binary [observed] value=" + ("b" * 64),
            "observable context, not a claim that the kernel or detector is an absolute root of trust",
        ]
        missing = [item for item in required if item not in output]
        if missing:
            raise RuntimeError("Trust Posture CLI output missing: " + repr(missing) + "\n" + output)
    finally:
        shutil.rmtree(root, ignore_errors=True)

    with tempfile.TemporaryDirectory(prefix="rescue-trust-posture-live-") as live_root:
        config = os.path.join(live_root, "posture.conf")
        archive_root = os.path.join(live_root, "archives")
        report_root = os.path.join(live_root, "reports")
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
""")
        live_session = run_live_watch(rescue, config)
        rows = archived_posture_rows(live_session)
        if len(rows) != 1:
            raise RuntimeError(f"expected exactly one startup trust-posture snapshot, got {len(rows)}")
        attrs = rows[0].get("attributes", {})
        required_attrs = {
            "trust_schema": "1",
            "trust_rescue_binary_status": "observed",
            "trust_kernel_taint_status": "observed",
            "trust_collector_protocol_status": "observed",
            "trust_semantics": "observable-facts-not-root-of-trust",
        }
        mismatched = {key: (attrs.get(key), value) for key, value in required_attrs.items()
                      if attrs.get(key) != value}
        if mismatched:
            raise RuntimeError("live trust-posture snapshot contract mismatch: " + repr(mismatched))
        if not attrs.get("boot_id"):
            raise RuntimeError("live trust-posture snapshot did not record a boot ID")
        digest = attrs.get("trust_rescue_binary_value", "")
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise RuntimeError("live trust-posture snapshot did not record a SHA-256 executable digest")
        live_output = run([rescue, "posture", "--no-config", live_session])
        required_live = [
            "Recorded posture snapshot: yes",
            "trust_posture_recorded [observed] value=true",
            "rescue_binary [observed] value=" + digest,
            "kernel_taint [observed]",
            "coverage-archive",
            "coverage-filesystem-watch",
        ]
        missing_live = [item for item in required_live if item not in live_output]
        if missing_live:
            raise RuntimeError("live Trust Posture replay output missing: " + repr(missing_live) + "\n" + live_output)

    print("Trust Posture / Sensor Epoch synthetic + live integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
