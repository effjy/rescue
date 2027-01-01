#!/usr/bin/env python3
"""Exercise signed-baseline diff and unsigned reviewed-update workflow."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile


def run(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True)


def main() -> int:
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-baseline-review-") as root:
            private_key = os.path.join(root, "private.pem")
            public_key = os.path.join(root, "public.pem")
            approved = os.path.join(root, "approved.json")
            live_diff = os.path.join(root, "live-diff.json")
            candidate = os.path.join(root, "candidate.json")
            candidate_diff = os.path.join(root, "candidate-diff.json")

            fixture_helper = os.path.join(os.path.dirname(binary), "build", "make-baseline-fixture")
            commands = [
                [binary, "baseline", "keygen", "--no-config", "--private", private_key,
                 "--public", public_key],
                [fixture_helper, approved],
                [binary, "baseline", "approve", "--no-config", approved, "--key", private_key],
                [binary, "baseline", "verify", "--no-config", approved, "--key", public_key],
            ]
            for command in commands:
                result = run(command)
                if result.returncode != 0:
                    raise RuntimeError("command failed: " + " ".join(command) + "\n" + result.stderr)

            live_commands = [
                [binary, "baseline", "diff", "--no-config", approved, "--key", public_key,
                 "--output", live_diff],
                [binary, "baseline", "update", "--no-config", approved, "--key", public_key,
                 "--calibration", "1", "--output", candidate,
                 "--diff-output", candidate_diff],
            ]
            live_available = True
            for command in live_commands:
                result = run(command)
                if result.returncode == 0:
                    continue
                if "verified root collector is required" in result.stderr:
                    live_available = False
                    break
                raise RuntimeError("command failed: " + " ".join(command) + "\n" + result.stderr)

            if not live_available:
                print("Baseline signing/verification passed; collector-backed diff/update SKIPPED (verified root collector unavailable).")
                return 0

            for path in (live_diff, candidate_diff):
                data = json.load(open(path, "r", encoding="utf-8"))
                if data.get("format") != "rescue-baseline-diff" or "summary" not in data:
                    raise RuntimeError(f"invalid reviewable diff: {path}")

            candidate_data = json.load(open(candidate, "r", encoding="utf-8"))
            metadata = candidate_data.get("payload", {}).get("collection", {})
            if candidate_data.get("signature") is not None:
                raise RuntimeError("reviewed update candidate was unexpectedly signed")
            if metadata.get("policy") != "operator-approval-required":
                raise RuntimeError("reviewed update candidate does not require operator approval")
            if not str(metadata.get("provenance", "")).startswith("reviewed-update-from:"):
                raise RuntimeError("reviewed update candidate lacks source provenance")

            verify_candidate = run([binary, "baseline", "verify", "--no-config", candidate,
                                    "--key", public_key])
            if verify_candidate.returncode == 0 or "UNSIGNED" not in verify_candidate.stdout:
                raise RuntimeError("unsigned reviewed candidate did not remain untrusted")
    except (OSError, RuntimeError, json.JSONDecodeError) as error:
        print(f"Rescue baseline-review integration failed: {error}", file=sys.stderr)
        return 1
    print("Baseline diff and reviewed-update integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
