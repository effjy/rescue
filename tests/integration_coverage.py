#!/usr/bin/env python3
import os
import shutil
import subprocess
import sys

PID = "4242"
START = "987654"


def run(args):
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"command failed ({result.returncode}): {' '.join(args)}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    return result.stdout


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: integration_coverage.py RESCUE_BINARY COVERAGE_TEST_BINARY")
    rescue = os.path.abspath(sys.argv[1])
    fixture = os.path.abspath(sys.argv[2])
    emitted = run([fixture, "--emit-cli-fixtures"])
    paths = {}
    for line in emitted.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key in {"PROVEN", "DISPROVEN", "INDETERMINATE"}:
                paths[key] = value
    if set(paths) != {"PROVEN", "DISPROVEN", "INDETERMINATE"}:
        raise RuntimeError("fixture helper did not emit all expected archives: " + emitted)
    roots = {os.path.dirname(value) for value in paths.values()}
    try:
        ledger = run([rescue, "coverage", "--no-config", paths["PROVEN"]])
        required = ["Coverage Ledger v1", "Archive verification: VERIFIED finalized schema-v1 archive", "process-identity", "network", "reconciled"]
        missing = [item for item in required if item not in ledger]
        if missing:
            raise RuntimeError("coverage CLI output missing: " + repr(missing) + "\n" + ledger)

        proven = run([rescue, "prove", "no-remote-network", "--no-config", paths["PROVEN"],
                      "--pid", PID, "--start-time", START,
                      "--from-sequence", "3", "--to-sequence", "5"])
        if "PROVEN-WITHIN-COVERAGE" not in proven or "Blocking dependencies: none" not in proven:
            raise RuntimeError("negative proof did not produce a bounded PROVEN result:\n" + proven)

        disproven = run([rescue, "prove", "no-remote-network", "--no-config", paths["DISPROVEN"],
                         "--pid", PID, "--start-time", START,
                         "--from-sequence", "3", "--to-sequence", "4"])
        if "DISPROVEN" not in disproven or "4" not in disproven or "Contradicting evidence" not in disproven:
            raise RuntimeError("positive network evidence did not disprove the claim:\n" + disproven)

        indeterminate = run([rescue, "prove", "no-remote-network", "--no-config", paths["INDETERMINATE"],
                             "--pid", PID, "--start-time", START,
                             "--from-sequence", "3", "--to-sequence", "5"])
        if "INDETERMINATE" not in indeterminate or "network" not in indeterminate.lower() or "lost" not in indeterminate.lower():
            raise RuntimeError("network loss did not produce an explained INDETERMINATE result:\n" + indeterminate)
    finally:
        for root in roots:
            shutil.rmtree(root, ignore_errors=True)
    print("Coverage Ledger / Provable Answer CLI integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
