#!/usr/bin/env python3
"""Root/systemd runtime regression for the rescue-collector sandbox policy.

This does not make the collector perform prohibited actions.  Instead it runs a tiny
probe under the exact hardening properties locked by the packaged service contract.
The static policy test binds those properties to rescue-collector.service; this test
proves the kernel/systemd enforcement semantics on the host executing check-root.
"""
from __future__ import annotations

import errno
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
UNIT = ROOT / "packaging/systemd/rescue-collector.service"

HARDENING_KEYS = {
    "CapabilityBoundingSet",
    "NoNewPrivileges",
    "ProtectSystem",
    "ProtectHome",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectControlGroups",
    "ProtectKernelLogs",
    "ProtectClock",
    "ProtectHostname",
    "PrivateDevices",
    "RestrictNamespaces",
    "RestrictSUIDSGID",
    "RestrictRealtime",
    "RestrictAddressFamilies",
    "SystemCallFilter",
    "LockPersonality",
    "MemoryDenyWriteExecute",
    "SystemCallArchitectures",
    "UMask",
}


def service_properties() -> list[tuple[str, str]]:
    section = ""
    result: list[tuple[str, str]] = []
    for raw in UNIT.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section != "Service" or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key in HARDENING_KEYS:
            result.append((key, value))
    return result


def systemd_available() -> tuple[bool, str]:
    systemd_run = shutil.which("systemd-run")
    systemctl = shutil.which("systemctl")
    if systemd_run is None or systemctl is None:
        return False, "systemd-run/systemctl unavailable"
    result = subprocess.run(
        [systemctl, "show", "--property=Version", "--value", "--no-pager"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0 or not result.stdout.strip():
        detail = result.stderr.strip().splitlines()
        return False, detail[0] if detail else "system manager unavailable"
    return True, result.stdout.strip()


BASE_PROBE = r'''#!/usr/bin/env python3
import errno
import os
import pathlib
import socket
import sys

failures = []


def fail(message):
    failures.append(message)


def expect_blocked(label, action):
    try:
        action()
    except OSError as error:
        if error.errno not in (errno.EPERM, errno.EACCES, errno.EROFS, errno.EAFNOSUPPORT):
            fail(f"{label}: blocked with unexpected errno {error.errno}: {error}")
        return
    fail(f"{label}: unexpectedly succeeded")


def create_file(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    os.unlink(path)


def write_kernel_control():
    fd = os.open("/proc/sys/kernel/randomize_va_space", os.O_WRONLY)
    os.close(fd)


def internet_socket():
    descriptor = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    descriptor.close()


# Non-fatal sandbox denials stay in one probe so failures can be reported normally.
create_target = f"/etc/rescue-collector-sandbox-probe-{os.getpid()}"
home_target = f"/root/rescue-collector-sandbox-probe-{os.getpid()}"
expect_blocked("host filesystem mutation", lambda: create_file(create_target))
expect_blocked("root-home mutation", lambda: create_file(home_target))
expect_blocked("kernel tunable mutation", write_kernel_control)
expect_blocked("AF_INET socket", internet_socket)

# Positive controls: required observer families remain usable.
try:
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    left.close(); right.close()
except OSError as error:
    fail(f"AF_UNIX positive control failed: {error}")

if hasattr(socket, "AF_NETLINK"):
    try:
        descriptor = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
        descriptor.close()
    except OSError as error:
        fail(f"AF_NETLINK positive control failed: {error}")

# Capability envelope: only read/search, procfs ptrace-class access and net admin.
status = pathlib.Path("/proc/self/status").read_text(encoding="utf-8")
fields = {}
for line in status.splitlines():
    if ":" in line:
        key, value = line.split(":", 1)
        fields[key] = value.strip()
expected = (1 << 2) | (1 << 12) | (1 << 19)  # DAC_READ_SEARCH, NET_ADMIN, SYS_PTRACE
for key in ("CapBnd", "CapPrm", "CapEff"):
    try:
        actual = int(fields[key], 16)
    except (KeyError, ValueError):
        fail(f"{key}: unavailable")
        continue
    if actual != expected:
        fail(f"{key}: expected 0x{expected:x}, got 0x{actual:x}")

# The read-only privilege envelope must still support representative protected reads.
try:
    with open("/etc/shadow", "rb") as stream:
        stream.read(1)
except OSError as error:
    fail(f"protected metadata positive read failed: {error}")

if failures:
    for item in failures:
        print(f"FAILED: {item}", file=sys.stderr, flush=True)
    raise SystemExit(1)
print("Collector sandbox base negative/positive probe passed.", flush=True)
'''

FORK_PROBE = r'''#!/usr/bin/env python3
import errno
import os
import sys

print("FORK_PROBE_ARMED", flush=True)
try:
    pid = os.fork()
except OSError as error:
    if error.errno in (errno.EPERM, errno.EACCES):
        print(f"FORK_PROBE_BLOCKED_ERRNO={error.errno}", flush=True)
        raise SystemExit(0)
    print(f"FORK_PROBE_UNEXPECTED_ERRNO={error.errno}", file=sys.stderr, flush=True)
    raise

if pid == 0:
    os._exit(0)
os.waitpid(pid, 0)
print("FORK_PROBE_UNEXPECTED_SUCCESS", flush=True)
raise SystemExit(0)
'''


def classify_fork_probe(returncode: int, stdout: str, stderr: str) -> str:
    """Accept an errno denial or an expected fatal seccomp termination after arming."""
    if "FORK_PROBE_ARMED" not in stdout:
        raise RuntimeError(
            "fork probe did not reach the protected syscall; "
            f"rc={returncode} stdout={stdout!r} stderr={stderr!r}"
        )
    if "FORK_PROBE_UNEXPECTED_SUCCESS" in stdout:
        raise RuntimeError("fork unexpectedly succeeded under collector sandbox")
    if "FORK_PROBE_UNEXPECTED_ERRNO=" in stderr:
        raise RuntimeError(f"fork failed with unexpected errno: {stderr.strip()}")
    if "FORK_PROBE_BLOCKED_ERRNO=" in stdout:
        if returncode != 0:
            raise RuntimeError(
                "fork probe reported errno denial but transient unit returned nonzero: "
                f"rc={returncode} stdout={stdout!r} stderr={stderr!r}"
            )
        return "errno-denied"
    if returncode != 0:
        return "fatal-seccomp-denied"
    raise RuntimeError(
        "fork probe reached fork but produced neither a denial nor an unexpected-success marker"
    )


def self_test() -> None:
    assert classify_fork_probe(1, "FORK_PROBE_ARMED\n", "") == "fatal-seccomp-denied"
    assert classify_fork_probe(
        0, "FORK_PROBE_ARMED\nFORK_PROBE_BLOCKED_ERRNO=1\n", ""
    ) == "errno-denied"
    invalid = (
        (1, "", ""),
        (0, "FORK_PROBE_ARMED\nFORK_PROBE_UNEXPECTED_SUCCESS\n", ""),
        (0, "FORK_PROBE_ARMED\n", "FORK_PROBE_UNEXPECTED_ERRNO=22\n"),
    )
    for returncode, stdout, stderr in invalid:
        try:
            classify_fork_probe(returncode, stdout, stderr)
        except RuntimeError:
            continue
        raise AssertionError(
            f"fork classifier accepted invalid fixture: rc={returncode} "
            f"stdout={stdout!r} stderr={stderr!r}"
        )


def main() -> int:
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        self_test()
        print("Collector sandbox runtime classifier self-test passed.")
        return 0
    if len(sys.argv) != 1:
        raise RuntimeError("usage: integration_collector_sandbox_runtime.py [--self-test]")
    if os.geteuid() != 0:
        print("SKIP: collector sandbox runtime test requires uid 0")
        return 0
    available, detail = systemd_available()
    if not available:
        print(f"SKIP: live systemd manager unavailable: {detail}")
        return 0

    with tempfile.TemporaryDirectory(prefix="rescue-sandbox-runtime-") as tmp:
        tmp_path = pathlib.Path(tmp)
        base_probe = tmp_path / "base_probe.py"
        fork_probe = tmp_path / "fork_probe.py"
        base_probe.write_text(BASE_PROBE, encoding="utf-8")
        fork_probe.write_text(FORK_PROBE, encoding="utf-8")
        base_probe.chmod(0o755)
        fork_probe.chmod(0o755)

        def run_probe(suffix: str, probe: pathlib.Path) -> subprocess.CompletedProcess[str]:
            unit_name = f"rescue-sandbox-probe-{os.getpid()}-{suffix}"
            command = [
                shutil.which("systemd-run") or "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                f"--unit={unit_name}",
                "--property=Type=exec",
                "--property=User=root",
                "--property=Group=root",
            ]
            for key, value in service_properties():
                command.append(f"--property={key}={value}")
            command.extend([sys.executable, str(probe)])
            return subprocess.run(
                command,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )

        base = run_probe("base", base_probe)
        if base.returncode != 0:
            raise RuntimeError(
                f"sandbox base probe failed rc={base.returncode}\n"
                f"stdout:\n{base.stdout}\nstderr:\n{base.stderr}"
            )
        if "Collector sandbox base negative/positive probe passed." not in base.stdout:
            raise RuntimeError(f"sandbox base probe success marker absent: {base.stdout!r}")

        fork = run_probe("fork", fork_probe)
        fork_mode = classify_fork_probe(fork.returncode, fork.stdout, fork.stderr)

        print(base.stdout.strip())
        print(f"Collector sandbox fork denial passed ({fork_mode}).")
        print(f"Live systemd sandbox enforcement passed (systemd {detail}).")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Collector sandbox runtime integration failed: {error}", file=sys.stderr)
        raise SystemExit(1)
