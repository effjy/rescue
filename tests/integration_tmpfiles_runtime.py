#!/usr/bin/env python3
"""Regression for Beta1 field failure: /run/rescue must be root:rescue 0750."""
from __future__ import annotations

import os
import pathlib
import shutil
import stat
import subprocess
import tempfile


def main() -> int:
    if os.geteuid() != 0:
        print("SKIP: tmpfiles root-ownership repair requires uid 0")
        return 0
    tmpfiles = shutil.which("systemd-tmpfiles")
    if tmpfiles is None:
        raise RuntimeError("systemd-tmpfiles is required for this integration")

    source = pathlib.Path("packaging/tmpfiles/rescue.conf").resolve()
    with tempfile.TemporaryDirectory(prefix="rescue-tmpfiles-") as tmp:
        root = pathlib.Path(tmp)
        (root / "etc").mkdir(parents=True)
        (root / "usr/lib/tmpfiles.d").mkdir(parents=True)
        runtime = root / "run/rescue"
        runtime.mkdir(parents=True)

        (root / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8"
        )
        rescue_gid = 986
        (root / "etc/group").write_text(
            f"root:x:0:\nrescue:x:{rescue_gid}:\n", encoding="utf-8"
        )
        shutil.copy2(source, root / "usr/lib/tmpfiles.d/rescue.conf")

        os.chown(runtime, 0, 0)
        os.chmod(runtime, 0o750)
        before = runtime.stat()
        if before.st_uid != 0 or before.st_gid != 0 or stat.S_IMODE(before.st_mode) != 0o750:
            raise RuntimeError("could not establish root:root 0750 field-failure fixture")

        result = subprocess.run(
            [tmpfiles, f"--root={root}", "--create", "rescue.conf"],
            text=True,
            capture_output=True,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"systemd-tmpfiles failed rc={result.returncode}\n"
                f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
            )

        after = runtime.stat()
        if after.st_uid != 0 or after.st_gid != rescue_gid or stat.S_IMODE(after.st_mode) != 0o750:
            raise RuntimeError(
                "tmpfiles rule did not repair /run/rescue to root:rescue 0750: "
                f"uid={after.st_uid} gid={after.st_gid} mode={stat.S_IMODE(after.st_mode):o}"
            )

        # Idempotence: applying the rule again must preserve the corrected state.
        second = subprocess.run(
            [tmpfiles, f"--root={root}", "--create", "rescue.conf"],
            text=True,
            capture_output=True,
        )
        if second.returncode != 0:
            raise RuntimeError("second tmpfiles application failed")
        final = runtime.stat()
        if final.st_uid != 0 or final.st_gid != rescue_gid or stat.S_IMODE(final.st_mode) != 0o750:
            raise RuntimeError("tmpfiles repair was not idempotent")

    print("Runtime directory tmpfiles regression passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Runtime tmpfiles integration failed: {error}", file=__import__("sys").stderr)
        raise SystemExit(1)
