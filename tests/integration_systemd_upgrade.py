#!/usr/bin/env python3
"""Systemd upgrade helper migration, preservation, and fail-closed integration."""
from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile


def write(path: pathlib.Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def run(helper: str, mode: str, root: pathlib.Path, expected: int) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        [helper, mode, "--root", str(root), "--bindir", "/usr/local/bin"],
        text=True,
        capture_output=True,
    )
    if result.returncode != expected:
        raise RuntimeError(
            f"{mode} returned {result.returncode}, expected {expected}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def main() -> int:
    helper = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/rescue-systemd-upgrade")
    with tempfile.TemporaryDirectory(prefix="rescue-systemd-upgrade-") as tmp:
        root = pathlib.Path(tmp)
        write(
            root / "usr/lib/systemd/system/rescue-collector.service",
            "[Service]\nExecStart=/usr/local/bin/rescue-collector --idle-exit-ms 1000\n",
        )
        write(root / "usr/lib/systemd/system/rescue-collector.socket", "[Socket]\n")
        dropin = root / "etc/systemd/system/rescue-collector.service.d/override.conf"
        write(
            dropin,
            "[Service]\nCPUQuota=40%\nExecStart=\n"
            "ExecStart=/usr/local/bin/rescue-collector --socket /run/rescue/collector.sock "
            "--socket-group rescue --socket-mode 0660 --network-backend auto "
            "--memory-map-record-limit 16384 --memory-map-per-process 512\n",
        )
        preflight = run(helper, "preflight", root, 0)
        if "classification=known-legacy" not in preflight.stdout:
            raise RuntimeError("preflight did not identify known legacy override")
        migrated = run(helper, "migrate", root, 0)
        if "Systemd lifecycle configuration verified" not in migrated.stdout:
            raise RuntimeError("migration did not verify final lifecycle")
        text = dropin.read_text(encoding="utf-8")
        if "CPUQuota=40%" not in text or "ExecStart=" in text:
            raise RuntimeError("migration did not preserve hardening/remove only ExecStart")
        backups = list(dropin.parent.glob("override.conf.rescue-alpha7-backup-*"))
        if len(backups) != 1:
            raise RuntimeError("migration did not create exactly one timestamped backup")
        run(helper, "verify", root, 0)
        # Idempotent second migration: no additional backup and still valid.
        run(helper, "migrate", root, 0)
        if len(list(dropin.parent.glob("override.conf.rescue-alpha7-backup-*"))) != 1:
            raise RuntimeError("idempotent migration created an unnecessary backup")

        unknown = root / "etc/systemd/system/rescue-collector.service.d/custom.conf"
        write(unknown, "[Service]\nExecStart=\nExecStart=/opt/site-wrapper rescue-collector\n")
        rejected = run(helper, "preflight", root, 3)
        if str(unknown) not in rejected.stdout or "Refusing installation" not in rejected.stderr:
            raise RuntimeError("unknown conflict was not named and rejected")
        before = unknown.read_bytes()
        run(helper, "migrate", root, 3)
        if unknown.read_bytes() != before:
            raise RuntimeError("unknown conflict was modified")

    print("Systemd upgrade integration passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Systemd upgrade integration failed: {error}", file=sys.stderr)
        raise SystemExit(1)
