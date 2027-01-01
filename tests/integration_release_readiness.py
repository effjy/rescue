#!/usr/bin/env python3
"""Beta2 install/upgrade/reboot/uninstall release-readiness regression."""
from __future__ import annotations

import os
import pathlib
import shutil
import stat
import subprocess
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


def run(args: list[str], *, cwd: pathlib.Path = ROOT) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=cwd, text=True, capture_output=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"command failed rc={result.returncode}: {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def require_mode(path: pathlib.Path, expected: int) -> None:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"installed payload is not a direct regular file: {path}")
    actual = stat.S_IMODE(info.st_mode)
    if actual != expected:
        raise RuntimeError(f"mode mismatch for {path}: {actual:o} != {expected:o}")


def staged_install_upgrade_uninstall() -> None:
    with tempfile.TemporaryDirectory(prefix="rescue-beta2-stage-") as tmp:
        stage = pathlib.Path(tmp)
        make_base = ["make", f"DESTDIR={stage}", "PREFIX=/usr/local"]
        run(make_base + ["install"])

        rescue = stage / "usr/local/bin/rescue"
        collector = stage / "usr/local/bin/rescue-collector"
        service = stage / "usr/lib/systemd/system/rescue-collector.service"
        socket = stage / "usr/lib/systemd/system/rescue-collector.socket"
        tmpfiles = stage / "usr/lib/tmpfiles.d/rescue.conf"
        config = stage / "etc/rescue/rescue.conf"
        defaults = stage / "etc/rescue/rescue.conf.defaults"

        for path, mode in (
            (rescue, 0o755),
            (collector, 0o755),
            (service, 0o644),
            (socket, 0o644),
            (tmpfiles, 0o644),
            (defaults, 0o644),
        ):
            require_mode(path, mode)

        main_help = run([str(rescue), "--help"]).stdout.splitlines()[0]
        collector_help = run([str(collector), "--help"]).stdout.splitlines()[0]
        expected = f"Rescue {VERSION}"
        if expected not in main_help or expected not in collector_help:
            raise RuntimeError(
                f"staged binaries disagree with release identity {expected}: "
                f"main={main_help!r} collector={collector_help!r}"
            )

        tmpfiles_lines = [line.strip() for line in tmpfiles.read_text(encoding="utf-8").splitlines()]
        if "d /run/rescue 0750 root rescue -" not in tmpfiles_lines:
            raise RuntimeError("staged tmpfiles rule drifted")

        config.write_text("# beta2-preserve-fixture\n", encoding="utf-8")
        upgrade = run(make_base + ["install"])
        if config.read_text(encoding="utf-8") != "# beta2-preserve-fixture\n":
            raise RuntimeError("upgrade replaced the administrator configuration")
        expected_notice = f"Preserving existing {config}"
        defaults_notice = f"Current package defaults: {defaults}"
        if expected_notice not in upgrade.stdout or defaults_notice not in upgrade.stdout:
            raise RuntimeError("upgrade did not clearly surface preserved config and current defaults")

        packaged_defaults = (ROOT / "rescue.conf.example").read_text(encoding="utf-8")
        if defaults.read_text(encoding="utf-8") != packaged_defaults:
            raise RuntimeError("upgrade did not refresh rescue.conf.defaults to current package defaults")
        dumped_defaults = run([str(rescue), "--dump-default-config"]).stdout
        if dumped_defaults != packaged_defaults:
            raise RuntimeError("installed binary defaults differ from packaged rescue.conf.example")

        run(make_base + ["uninstall"])
        for path in (rescue, collector, service, socket, tmpfiles, defaults):
            if path.exists() or path.is_symlink():
                raise RuntimeError(f"staged uninstall left managed payload behind: {path}")
        if config.read_text(encoding="utf-8") != "# beta2-preserve-fixture\n":
            raise RuntimeError("staged uninstall did not preserve configuration")


def boot_recreation() -> None:
    tmpfiles_bin = shutil.which("systemd-tmpfiles")
    if tmpfiles_bin is None:
        raise RuntimeError("systemd-tmpfiles is required for boot-recreation regression")

    with tempfile.TemporaryDirectory(prefix="rescue-beta2-boot-") as tmp:
        root = pathlib.Path(tmp)
        (root / "usr/lib/tmpfiles.d").mkdir(parents=True)
        (root / "etc").mkdir(parents=True)
        runtime = root / "run/rescue"

        if os.geteuid() == 0:
            rescue_gid = 986
            (root / "etc/passwd").write_text(
                "root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8"
            )
            (root / "etc/group").write_text(
                f"root:x:0:\nrescue:x:{rescue_gid}:\n", encoding="utf-8"
            )
            shutil.copy2(ROOT / "packaging/tmpfiles/rescue.conf", root / "usr/lib/tmpfiles.d/rescue.conf")
            expected_uid, expected_gid = 0, rescue_gid
        else:
            # Non-root developer fallback: exercise the same absent-directory recreation
            # semantics with numeric current IDs. The beta stability contract separately
            # locks the production rule to root:rescue 0750.
            expected_uid, expected_gid = os.geteuid(), os.getegid()
            (root / "usr/lib/tmpfiles.d/rescue.conf").write_text(
                f"d /run/rescue 0750 {expected_uid} {expected_gid} -\n", encoding="utf-8"
            )

        if runtime.exists():
            raise RuntimeError("boot fixture unexpectedly began with /run/rescue present")
        run([tmpfiles_bin, f"--root={root}", "--create", "rescue.conf"])
        info = runtime.stat()
        if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (
            expected_uid,
            expected_gid,
            0o750,
        ):
            raise RuntimeError(
                "boot recreation produced wrong runtime metadata: "
                f"uid={info.st_uid} gid={info.st_gid} mode={stat.S_IMODE(info.st_mode):o}"
            )


def live_uninstall_contract() -> None:
    dry = run(
        [
            "make",
            "-n",
            "uninstall",
            "DESTDIR=",
            "BINDIR=/test/bin",
            "SYSCONFDIR=/test/etc/rescue",
            "SYSTEMDUNITDIR=/test/systemd",
            "TMPFILESDIR=/test/tmpfiles",
            "RUNDIR=/test/run/rescue",
            "SYSTEMCTL=systemctl",
        ]
    ).stdout
    required = (
        "systemctl disable --now rescue-collector.socket",
        "systemctl stop rescue-collector.service",
        "systemctl daemon-reload",
        "systemctl reset-failed rescue-collector.service",
        'rmdir "/test/run/rescue"',
        "Configuration file /test/etc/rescue/rescue.conf was preserved.",
    )
    missing = [item for item in required if item not in dry]
    if missing:
        raise RuntimeError(f"live uninstall lifecycle contract is incomplete: {missing}")


if __name__ == "__main__":
    try:
        staged_install_upgrade_uninstall()
        boot_recreation()
        live_uninstall_contract()
        print("Beta2 release-readiness integration passed.")
    except Exception as error:  # noqa: BLE001
        print(f"Beta2 release-readiness integration failed: {error}", file=__import__("sys").stderr)
        raise SystemExit(1)
