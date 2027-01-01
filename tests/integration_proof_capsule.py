#!/usr/bin/env python3
import os
import shutil
import stat
import subprocess
import sys
import tempfile

PID = "4242"
START = "987654"


def run(args, expect=0):
    result = subprocess.run(args, text=True, capture_output=True, check=False)
    if result.returncode != expect:
        raise RuntimeError(
            f"command returned {result.returncode}, expected {expect}: {' '.join(args)}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("usage: integration_proof_capsule.py RESCUE_BINARY COVERAGE_TEST_BINARY")
    rescue = os.path.abspath(sys.argv[1])
    fixture = os.path.abspath(sys.argv[2])
    emitted = run([fixture, "--emit-cli-fixtures"]).stdout
    paths = {}
    for line in emitted.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key in {"PROVEN", "DISPROVEN", "INDETERMINATE"}:
                paths[key] = value
    if set(paths) != {"PROVEN", "DISPROVEN", "INDETERMINATE"}:
        raise RuntimeError("fixture helper did not emit all archives: " + emitted)
    roots = {os.path.dirname(value) for value in paths.values()}
    work = tempfile.mkdtemp(prefix="rescue-proof-cli-")
    try:
        capsule = os.path.join(work, "proven.jsonl")
        exported = run([
            rescue, "prove", "no-remote-network", "--no-config", paths["PROVEN"],
            "--pid", PID, "--start-time", START,
            "--from-sequence", "3", "--to-sequence", "5",
            "--capsule", capsule,
        ]).stdout
        required = [
            "PROVEN-WITHIN-COVERAGE",
            "Claim dependency graph:",
            "archive-coverage [satisfied]",
            "network-coverage [satisfied]",
            "Proof Capsule payload SHA-256:",
        ]
        missing = [item for item in required if item not in exported]
        if missing:
            raise RuntimeError("capsule export output missing: " + repr(missing) + "\n" + exported)
        if stat.S_IMODE(os.stat(capsule).st_mode) != 0o600:
            raise RuntimeError("Proof Capsule is not mode 0600")

        internal = run([rescue, "proof", "verify", capsule]).stdout
        if ("UNSIGNED/INTERNALLY VALID PROOF CAPSULE" not in internal or
                "Proof Capsule schema: 3" not in internal or
                "Trust Posture / Sensor Epoch context: present" not in internal or
                "Principal provenance epoch context: present" not in internal or
                "Execution provenance epoch binding: UNAVAILABLE" not in internal or
                "NOT REQUESTED" not in internal):
            raise RuntimeError("standalone capsule verification overstated or omitted v3 context:\n" + internal)

        replay = run([rescue, "proof", "verify", capsule, "--archive", paths["PROVEN"]]).stdout
        if "SOURCE-REPLAY-VERIFIED PROOF CAPSULE" not in replay or "Source replay: VERIFIED" not in replay:
            raise RuntimeError("source replay did not verify the capsule:\n" + replay)

        run([
            rescue, "prove", "no-remote-network", paths["PROVEN"],
            "--pid", PID, "--start-time", START,
            "--from-sequence", "3", "--to-sequence", "5",
            "--capsule", capsule,
        ], expect=2)

        tampered = os.path.join(work, "tampered.jsonl")
        data = open(capsule, "rb").read()
        needle = b'"state":"satisfied"'
        if needle not in data:
            raise RuntimeError("capsule did not contain a dependency state")
        with open(tampered, "wb") as output:
            output.write(data.replace(needle, b'"state":"blocked"', 1))
        run([rescue, "proof", "verify", tampered], expect=2)

        disproven = os.path.join(work, "disproven.jsonl")
        out = run([
            rescue, "prove", "no-remote-network", paths["DISPROVEN"],
            "--pid", PID, "--start-time", START,
            "--from-sequence", "3", "--to-sequence", "4",
            "--capsule", disproven,
        ]).stdout
        if "DISPROVEN" not in out or "contradicting-network-evidence [contradicted]" not in out:
            raise RuntimeError("disproven capsule did not expose contradiction dependency:\n" + out)
        verified = run([rescue, "proof", "verify", disproven, "--archive", paths["DISPROVEN"]]).stdout
        if "Claim result: DISPROVEN" not in verified:
            raise RuntimeError("disproven capsule did not replay-verify:\n" + verified)

        indeterminate = os.path.join(work, "indeterminate.jsonl")
        out = run([
            rescue, "prove", "no-remote-network", paths["INDETERMINATE"],
            "--pid", PID, "--start-time", START,
            "--from-sequence", "3", "--to-sequence", "5",
            "--capsule", indeterminate,
        ]).stdout
        if "INDETERMINATE" not in out or "network-coverage [blocked]" not in out:
            raise RuntimeError("indeterminate capsule did not preserve blocked dependency:\n" + out)
    finally:
        shutil.rmtree(work, ignore_errors=True)
        for root in roots:
            shutil.rmtree(root, ignore_errors=True)
    print("Claim Dependency Graph / Proof Capsule CLI integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
