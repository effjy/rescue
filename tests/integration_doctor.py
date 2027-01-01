#!/usr/bin/env python3
"""Read-only operational preflight and compatibility checks."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time


def wait_for_socket(path: str, process: subprocess.Popen[str]) -> None:
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if process.poll() is not None:
            out, err = process.communicate()
            raise RuntimeError(f"collector exited early: {out} {err}")
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise RuntimeError("collector socket was not created")


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    fixture_helper = os.path.abspath(sys.argv[3] if len(sys.argv) > 3 else "./build/make-baseline-fixture")
    with tempfile.TemporaryDirectory(prefix="rescue-doctor-") as root:
        socket_path = os.path.join(root, "collector.sock")
        reports = os.path.join(root, "reports")
        os.mkdir(reports)
        collector = subprocess.Popen(
            [collector_binary, "--allow-non-root", "--socket", socket_path,
             "--socket-group", "", "--socket-mode", "0600"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env={**os.environ, "TERM": os.environ.get("TERM", "xterm")},
        )
        try:
            wait_for_socket(socket_path, collector)
            result = subprocess.run(
                [rescue, "doctor", "--no-config", "--report-dir", reports,
                 "--collector", "socket", "--collector-socket", socket_path,
                 "--require-collector", "--allow-unprivileged-collector"],
                text=True, capture_output=True,
            )
            required = ["operational preflight", "collector compatibility: protocol v13, snapshot v13",
                        "collector session:", "collector server health:",
                        "process event continuity:", "executable memory visibility:",
                        "Summary: failures=0 warnings=0"]
            missing = [item for item in required if item not in result.stdout]
            if result.returncode != 0 or missing:
                raise RuntimeError(f"doctor failed rc={result.returncode} missing={missing}\n{result.stdout}\n{result.stderr}")
        finally:
            collector.terminate()
            try:
                collector.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                collector.kill(); collector.communicate()

        failed = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "socket",
             "--collector-socket", socket_path, "--require-collector",
             "--allow-unprivileged-collector"], text=True, capture_output=True,
        )
        if failed.returncode != 3 or "[FAIL] collector connection" not in failed.stdout:
            raise RuntimeError("doctor did not fail closed for a required unavailable collector")

        degraded = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "auto",
             "--collector-socket", socket_path, "--allow-unprivileged-collector"],
            text=True, capture_output=True,
        )
        if degraded.returncode != 2 or "[WARN] collector connection" not in degraded.stdout:
            raise RuntimeError("doctor did not distinguish optional degraded collector coverage")

        direct = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "direct"],
            text=True, capture_output=True,
        )
        if direct.returncode != 0 or "direct in-process mode selected" not in direct.stdout:
            raise RuntimeError("doctor direct-mode preflight did not pass")


        # Doctor should evaluate the same complete default operator profile that bare
        # monitor mode auto-selects after `rescue baseline setup`.
        profile_home = os.path.join(root, "profile-home")
        os.mkdir(profile_home)
        baseline_private = os.path.join(profile_home, "baseline-private.pem")
        baseline_public = os.path.join(profile_home, "baseline-public.pem")
        evidence_private = os.path.join(profile_home, "rescue-evidence-private.pem")
        evidence_public = os.path.join(profile_home, "rescue-evidence-public.pem")
        approved_baseline = os.path.join(profile_home, "approved.baseline")
        subprocess.run(
            [rescue, "baseline", "keygen", "--no-config", "--private", baseline_private,
             "--public", baseline_public],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [rescue, "baseline", "keygen", "--no-config", "--private", evidence_private,
             "--public", evidence_public],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [fixture_helper, approved_baseline],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            [rescue, "baseline", "approve", "--no-config", approved_baseline,
             "--key", baseline_private],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        profile_doctor = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "direct"],
            text=True, capture_output=True, env={**os.environ, "HOME": profile_home},
        )
        if (profile_doctor.returncode != 0 or
                "[PASS] signed baseline: Valid" not in profile_doctor.stdout or
                "not configured; monitor will calibrate ephemerally" in profile_doctor.stdout):
            raise RuntimeError(
                "doctor did not evaluate the complete default operator profile\n"
                + profile_doctor.stdout + profile_doctor.stderr
            )

        systemd_root = os.path.join(root, "systemd-root")
        service = os.path.join(systemd_root, "usr/lib/systemd/system/rescue-collector.service")
        socket_unit = os.path.join(systemd_root, "usr/lib/systemd/system/rescue-collector.socket")
        os.makedirs(os.path.dirname(service), exist_ok=True)
        with open(service, "w", encoding="utf-8") as handle:
            handle.write(f"[Service]\nExecStart={os.path.dirname(rescue)}/rescue-collector --idle-exit-ms 1000\n")
        with open(socket_unit, "w", encoding="utf-8") as handle:
            handle.write("[Socket]\n")
        runtime_dir = os.path.join(systemd_root, "run/rescue")
        os.makedirs(runtime_dir, mode=0o750, exist_ok=True)
        os.chmod(runtime_dir, 0o750)
        runtime_socket_path = os.path.join(runtime_dir, "collector.sock")
        runtime_socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        runtime_socket.bind(runtime_socket_path)
        os.chmod(runtime_socket_path, 0o660)

        systemd_env = {
            **os.environ,
            "RESCUE_SYSTEMD_ROOT": systemd_root,
            "RESCUE_SYSTEMD_BINDIR": os.path.dirname(rescue),
        }
        clean_systemd = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "direct"],
            text=True, capture_output=True, env=systemd_env,
        )
        if (clean_systemd.returncode != 0 or
                "[PASS] collector systemd lifecycle" not in clean_systemd.stdout or
                "[PASS] collector runtime directory" not in clean_systemd.stdout or
                "[PASS] collector runtime socket" not in clean_systemd.stdout):
            raise RuntimeError(f"doctor did not accept clean systemd/runtime lifecycle\n{clean_systemd.stdout}")

        os.chmod(runtime_dir, 0o700)
        bad_runtime = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "direct"],
            text=True, capture_output=True, env=systemd_env,
        )
        if (bad_runtime.returncode != 3 or
                "[FAIL] collector runtime directory" not in bad_runtime.stdout or
                "expected fixture-owner:fixture-group 0750" not in bad_runtime.stdout):
            raise RuntimeError(f"doctor did not reject inaccessible runtime directory metadata\n{bad_runtime.stdout}")
        os.chmod(runtime_dir, 0o750)

        override = os.path.join(
            systemd_root, "etc/systemd/system/rescue-collector.service.d/override.conf"
        )
        os.makedirs(os.path.dirname(override), exist_ok=True)
        with open(override, "w", encoding="utf-8") as handle:
            handle.write(
                "[Service]\nExecStart=\n"
                f"ExecStart={os.path.dirname(rescue)}/rescue-collector --socket /run/rescue/collector.sock "
                "--socket-group rescue --socket-mode 0660 --network-backend auto\n"
            )
        legacy_systemd = subprocess.run(
            [rescue, "doctor", "--no-config", "--collector", "direct"],
            text=True, capture_output=True, env=systemd_env,
        )
        if legacy_systemd.returncode != 3 or override not in legacy_systemd.stdout or "legacy ExecStart override" not in legacy_systemd.stdout:
            raise RuntimeError(f"doctor did not name legacy lifecycle override\n{legacy_systemd.stdout}")
        runtime_socket.close()

    print("Operational doctor integration passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Doctor integration failed: {error}", file=sys.stderr)
        raise SystemExit(1)
