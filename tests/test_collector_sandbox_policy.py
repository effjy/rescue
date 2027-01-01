#!/usr/bin/env python3
"""Static contract for the installed rescue-collector systemd sandbox."""
from __future__ import annotations

import pathlib
import re
import sys

UNIT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "packaging/systemd/rescue-collector.service")


def fail(message: str) -> None:
    print(f"FAILED: {message}", file=sys.stderr)
    raise SystemExit(1)


def read_service(path: pathlib.Path) -> dict[str, list[str]]:
    # configparser cannot retain repeated SystemCallFilter= lines reliably, so
    # parse the tiny systemd unit directly while still enforcing [Service] scope.
    values: dict[str, list[str]] = {}
    section = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            continue
        if section != "Service" or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values.setdefault(key.strip(), []).append(value.strip())
    return values


if not UNIT.is_file():
    fail(f"missing collector unit: {UNIT}")
service = read_service(UNIT)


def one(key: str) -> str:
    vals = service.get(key, [])
    if len(vals) != 1:
        fail(f"{key} must occur exactly once, got {vals}")
    return vals[0]


def require_bool(key: str) -> None:
    if one(key).lower() != "true":
        fail(f"{key} must be true")

if one("User") != "root" or one("Group") != "rescue":
    fail("collector must retain the documented root:rescue service identity")
if one("NoNewPrivileges").lower() != "true":
    fail("NoNewPrivileges must remain enabled")

caps = set(one("CapabilityBoundingSet").split())
expected_caps = {"CAP_DAC_READ_SEARCH", "CAP_SYS_PTRACE", "CAP_NET_ADMIN"}
if caps != expected_caps:
    fail(f"capability envelope drifted: expected {sorted(expected_caps)}, got {sorted(caps)}")
for forbidden in {
    "CAP_DAC_OVERRIDE", "CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_BPF",
    "CAP_PERFMON", "CAP_SYS_BOOT", "CAP_SYS_RAWIO", "CAP_SYS_TIME",
    "CAP_SETUID", "CAP_SETGID", "CAP_CHOWN", "CAP_FOWNER",
}:
    if forbidden in caps:
        fail(f"forbidden ambient capability present: {forbidden}")

if one("ProtectSystem") != "strict":
    fail("ProtectSystem must be strict")
if one("ProtectHome") != "read-only":
    fail("ProtectHome must preserve read visibility without host writes")
for key in (
    "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
    "ProtectKernelLogs", "ProtectClock", "ProtectHostname", "PrivateDevices",
    "RestrictNamespaces", "RestrictSUIDSGID", "RestrictRealtime",
    "LockPersonality", "MemoryDenyWriteExecute",
):
    require_bool(key)

families = set(one("RestrictAddressFamilies").split())
if families != {"AF_UNIX", "AF_NETLINK"}:
    fail(f"address-family envelope drifted: {sorted(families)}")
if one("SystemCallArchitectures") != "native":
    fail("SystemCallArchitectures must remain native")
if one("UMask") != "0077":
    fail("collector UMask must be 0077")

filter_values = service.get("SystemCallFilter", [])
filters = " ".join(value[1:] if value.startswith("~") else value for value in filter_values)
for required in (
    "clone", "clone3", "fork", "vfork", "unshare", "setns", "ptrace",
    "process_vm_readv", "process_vm_writev", "@mount", "@module", "@reboot",
    "@swap", "@clock", "@raw-io", "bpf", "perf_event_open", "kexec_load",
):
    if not re.search(rf"(?:^|\s){re.escape(required)}(?:\s|$)", filters):
        fail(f"missing syscall denial: {required}")
if any(not value.startswith("~") for value in filter_values):
    fail("collector syscall contract must be a deny-list, not a fragile allow-list")

# Guard the two most important compatibility decisions: do not hide procfs or homes.
for forbidden_key in ("ProtectProc", "ProcSubset", "InaccessiblePaths"):
    if forbidden_key in service:
        fail(f"{forbidden_key} requires a separate visibility review before use")

print("Collector systemd sandbox policy contract passed.")
