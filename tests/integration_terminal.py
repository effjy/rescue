#!/usr/bin/env python3
"""Pseudo-terminal tests for Rescue controls and persistent baseline startup."""

from __future__ import annotations

import glob
import gzip
import os
import shutil
import pty
import select
import subprocess
import sys
import tempfile
import time


def run_terminal(binary: str, arguments: list[str], report_dir: str) -> tuple[str, str, bytes]:
    pid, fd = pty.fork()
    if pid == 0:
        environment = dict(os.environ)
        environment.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], environment)

    output = bytearray()
    deadline = time.monotonic() + 15.0
    sent = False
    status = None
    try:
        while time.monotonic() < deadline:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            if not sent and time.monotonic() + 13.0 > deadline:
                os.write(fd, b"ihhppRqs")
                sent = True
            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, 15)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("terminal session timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Rescue did not exit cleanly: " + output.decode(errors="replace"))
    reports = glob.glob(os.path.join(report_dir, "rescue-report-*.html"))
    if len(reports) != 1:
        raise RuntimeError(f"expected one HTML report, found {len(reports)}")
    return reports[0], open(reports[0], "r", encoding="utf-8").read(), bytes(output)


def require(report: str, values: list[str]) -> None:
    missing = [value for value in values if value not in report]
    if missing:
        raise RuntimeError(f"report is missing expected content: {missing}")


def require_order(report: str, values: list[str]) -> None:
    positions = [report.find(value) for value in values]
    missing = [value for value, position in zip(values, positions) if position < 0]
    if missing:
        raise RuntimeError(f"report is missing ordered content: {missing}")
    if positions != sorted(positions):
        raise RuntimeError(f"report section priority order drifted: {values}")


def main() -> int:
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-integration-") as root:
            ephemeral_reports = os.path.join(root, "ephemeral-reports")
            signed_reports = os.path.join(root, "signed-reports")
            invalid_reports = os.path.join(root, "invalid-reports")
            os.mkdir(ephemeral_reports)
            os.mkdir(signed_reports)
            os.mkdir(invalid_reports)

            ephemeral_report_path, report, terminal_output = run_terminal(
                binary,
                ["--no-config", "--collector", "direct", "--calibration", "1", "--refresh", "50",
                 "--report-dir", ephemeral_reports],
                ephemeral_reports,
            )
            require(report, ["Rescue 0.7.18", "Observation schema v1", "Process reconciliation identity",
                             "Process reconciliation diagnostics",
                             "Selected observation timeline", "EPHEMERAL",
                             "Assessment validity", "DEGRADED", "Triage signal score",
                             "Assessment Validity v1", "assessment-validity-v1",
                             "triage-assessment-prerequisites-not-host-cleanliness",
                             "Assessment facet: trusted-baseline",
                             "Assessment facet: privileged-observation-path",
                             "Assessment facet: event-continuity",
                             "Assessment facet: evidence-continuity",
                             "Assessment facet: selected-core-coverage",
                             "not a host-cleanliness probability",
                             "Network attribution", "Executable memory mappings",
                             "Executable-memory backend", "Attributed network sockets",
                             "Package alarm semantics", "owned-unverified",
                             "Content-equivalent persistence rewrites",
                             "Current content-equivalent rewrites",
                             "Execution Provenance Epoch v1",
                             "binding_primitive_not_authorization",
                             "Sensor-to-Principal Continuity v1",
                             "pipewire-capture-principal-epoch-v1",
                             "Stable Socket Object Continuity v1",
                             "stable-socket-object-continuity-v1",
                             "same_tuple_not_same_socket_object",
                             "network_activity_causal_attribution=not_claimed",
                             "sensor_absence_claimed=false",
                             "PipeWire backend unavailable",
                             "No active PipeWire capture relation is retained",
                             "RIVET Stable Accounting-Scope Delta Binding v1",
                             "stable_scope_delta_binding=membership-at-both-endpoints-only",
                             "per_principal_delta_allocation=not_implemented",
                             "quantitative_resource_allocation=not_implemented",
                             "resource_causality=not_claimed",
                             "semantic_bpf_attribution=not_implemented",
                             "reset-or-wrap",
                             "Bounded Negative Claim Envelope v1",
                             "bounded-negative-claim-envelope-v1",
                             "bounded-absence-evidence-not-host-cleanliness",
                             "host_cleanliness_probability=not_claimed",
                             "negative_claim_admissible=",
                             "Persistence Surface Coverage Ledger v1",
                             "persistence_absence_claimed=false",
                             "Persistence Transition Coherence v1",
                             "systemd-service-exec-coherence-v1",
                             "writer_identity_trusted=false",
                             "causal_attribution=not_claimed",
                             "Writer identity is context only, never an allowlist",
                             "repeated files do not multiply the penalty",
                             "Report evidence bundle", "segmented full-session replay"])
            require_order(report, [
                "<h2>Active findings</h2>",
                "<h2>Bounded incident correlation</h2>",
                "<h2>Process reconciliation diagnostics</h2>",
                "<h2>System and configuration summary</h2>",
                "<h2>Effect Obligation Ledger v1</h2>",
            ])
            if b"Triage signal:" not in terminal_output or b"ASSESSMENT DEGRADED" not in terminal_output:
                raise RuntimeError("terminal did not make degraded assessment validity outrank the triage score")
            if "Integrity score" in report:
                raise RuntimeError("legacy Integrity score label survived Assessment Validity v1 presentation")
            if b"PROCESS INVESTIGATION" not in terminal_output or b"start=" not in terminal_output:
                raise RuntimeError("terminal investigation view did not render an exact process identity")
            if b"Peq=" not in terminal_output:
                raise RuntimeError("terminal did not expose content-equivalent persistence telemetry")
            if b" | Watch " not in terminal_output:
                raise RuntimeError("terminal top line did not expose the inline Watch uptime counter")
            if b"F  Run filesystem Active Coverage Challenge" not in terminal_output or \
                    b"tmpfs-file-lifecycle-v1" not in terminal_output:
                raise RuntimeError("live h help did not advertise the manual F filesystem challenge")
            if b"K  Run process/network Active Coverage Challenge" not in terminal_output or \
                    b"process-loopback-udp-v1" not in terminal_output:
                raise RuntimeError("live h help did not advertise the manual K process/network challenge")
            if "Package-managed persistence file failed verification" in report:
                raise RuntimeError("coverage-only package states were mislabeled as failures")
            if os.path.getsize(ephemeral_report_path) > 10 * 1024 * 1024:
                raise RuntimeError("compact HTML report exceeded 10 MiB")
            unsigned_index = ephemeral_report_path + ".evidence.index.json"
            if not os.path.isfile(unsigned_index):
                raise RuntimeError("unsigned segmented evidence index was not created")
            unsigned_verified = subprocess.run(
                [binary, "evidence", "verify-index", unsigned_index],
                text=True, capture_output=True,
            )
            if unsigned_verified.returncode != 0 or "UNSIGNED/INTERNALLY VALID INDEX" not in unsigned_verified.stdout:
                raise RuntimeError("unsigned segmented evidence did not verify: " + unsigned_verified.stderr)
            sessions = glob.glob(os.path.join(ephemeral_reports, "rescue-session-*"))
            if len(sessions) != 1:
                raise RuntimeError(f"expected one finalized observation archive, found {len(sessions)}")
            session = sessions[0]
            manifest_path = os.path.join(session, "session.json")
            manifest = open(manifest_path, "r", encoding="utf-8").read()
            require(manifest, ["rescue-observation-session", '"state": "finalized"',
                               '"compression": "gzip"'])
            if not glob.glob(os.path.join(session, "events-*.jsonl.gz")):
                raise RuntimeError("observation archive did not create a gzip segment")
            inspected = subprocess.run(
                [binary, "archive", "inspect", "--no-config", session],
                text=True, capture_output=True,
            )
            if inspected.returncode != 0 or "rescue-observation-session" not in inspected.stdout:
                raise RuntimeError("archive inspect failed: " + inspected.stderr)
            verified_archive = subprocess.run(
                [binary, "archive", "verify", "--no-config", session],
                text=True, capture_output=True,
            )
            if verified_archive.returncode != 0 or "Archive verification passed" not in verified_archive.stdout:
                raise RuntimeError("archive verify failed: " + verified_archive.stderr)
            queried = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "startup", "--limit", "10"],
                text=True, capture_output=True,
            )
            if queried.returncode != 0 or '"source":"startup"' not in queried.stdout:
                raise RuntimeError("archive query failed: " + queried.stderr)
            persistence_query = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "persistence-coherence", "--limit", "100"],
                text=True, capture_output=True,
            )
            if persistence_query.returncode != 0 or \
                    '"source":"persistence-coherence"' not in persistence_query.stdout or \
                    '"coherence_checkpoint":"true"' not in persistence_query.stdout or \
                    '"writer_identity_trusted":"false"' not in persistence_query.stdout or \
                    '"causal_attribution":"not_claimed"' not in persistence_query.stdout:
                raise RuntimeError("persistence-coherence checkpoint/query contract failed: " +
                                   persistence_query.stderr + persistence_query.stdout)
            persistence_coverage_query = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "persistence-surface-coverage", "--limit", "10000"],
                text=True, capture_output=True,
            )
            if persistence_coverage_query.returncode != 0 or \
                    '"source":"persistence-surface-coverage"' not in persistence_coverage_query.stdout or \
                    '"persistence_surface_coverage_checkpoint":"true"' not in persistence_coverage_query.stdout or \
                    '"negative_claim_prerequisites_complete":' not in persistence_coverage_query.stdout or \
                    '"persistence_absence_claimed":"false"' not in persistence_coverage_query.stdout:
                raise RuntimeError("persistence-surface-coverage checkpoint/query contract failed: " +
                                   persistence_coverage_query.stderr + persistence_coverage_query.stdout)
            if '"negative_claim_complete":' in persistence_coverage_query.stdout:
                raise RuntimeError("obsolete persistence coverage checkpoint key was serialized")
            bounded_claim_query = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "bounded-negative-claim", "--limit", "100"],
                text=True, capture_output=True,
            )
            if bounded_claim_query.returncode != 0 or \
                    '"source":"bounded-negative-claim"' not in bounded_claim_query.stdout or \
                    '"bounded_negative_claim_model":"bounded-negative-claim-envelope-v1"' not in bounded_claim_query.stdout or \
                    '"positive_evidence_count_interpretation":"transition-events-plus-current-positive-relations-not-unique-entities"' not in bounded_claim_query.stdout or \
                    '"host_cleanliness_probability":"not_claimed"' not in bounded_claim_query.stdout or \
                    '"entity_suspicion_from_observation_degradation":"none"' not in bounded_claim_query.stdout:
                raise RuntimeError("bounded negative claim archive contract missing: " +
                                   bounded_claim_query.stderr + bounded_claim_query.stdout)
            query_output = os.path.join(root, "startup-query.jsonl")
            exported = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "startup", "--limit", "10", "--output", query_output],
                text=True, capture_output=True,
            )
            if exported.returncode != 0 or not os.path.isfile(query_output):
                raise RuntimeError("archive query output failed: " + exported.stderr)
            if os.stat(query_output).st_mode & 0o077:
                raise RuntimeError("archive query output is not private")
            refused = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--limit", "1", "--output", query_output],
                text=True, capture_output=True,
            )
            if refused.returncode == 0 or "refusing to overwrite" not in refused.stderr:
                raise RuntimeError("archive query unexpectedly overwrote an existing output")

            # Alpha9 archive-query hardening: query must validate headers and create
            # exports atomically/private rather than silently skipping metadata.
            first_segment = sorted(glob.glob(os.path.join(session, "events-*.jsonl.gz")))[0]

            bad_header_session = os.path.join(root, "bad-header-session")
            shutil.copytree(session, bad_header_session)
            bad_segment = sorted(glob.glob(os.path.join(bad_header_session, "events-*.jsonl.gz")))[0]
            with gzip.open(bad_segment, "rt", encoding="utf-8") as stream:
                bad_lines = stream.readlines()
            bad_lines[0] = bad_lines[0].replace('"schema_version":1', '"schema_version":99')
            with gzip.open(bad_segment, "wt", encoding="utf-8") as stream:
                stream.writelines(bad_lines)
            bad_header = subprocess.run(
                [binary, "archive", "query", "--no-config", bad_header_session, "--limit", "1"],
                text=True, capture_output=True,
            )
            if bad_header.returncode == 0 or "header" not in bad_header.stderr.lower():
                raise RuntimeError("archive query accepted an invalid segment schema/header")

            missing_header_session = os.path.join(root, "missing-header-session")
            shutil.copytree(session, missing_header_session)
            missing_segment = sorted(glob.glob(os.path.join(missing_header_session, "events-*.jsonl.gz")))[0]
            with gzip.open(missing_segment, "rt", encoding="utf-8") as stream:
                missing_lines = stream.readlines()
            with gzip.open(missing_segment, "wt", encoding="utf-8") as stream:
                stream.writelines(missing_lines[1:])
            missing_header = subprocess.run(
                [binary, "archive", "query", "--no-config", missing_header_session, "--limit", "1"],
                text=True, capture_output=True,
            )
            if missing_header.returncode == 0 or "header" not in missing_header.stderr.lower():
                raise RuntimeError("archive query silently skipped a missing segment header")

            noncanonical_session = os.path.join(root, "noncanonical-session")
            shutil.copytree(session, noncanonical_session)
            shutil.copy2(first_segment, os.path.join(noncanonical_session, "events-1.jsonl.gz"))
            noncanonical = subprocess.run(
                [binary, "archive", "query", "--no-config", noncanonical_session, "--limit", "1"],
                text=True, capture_output=True,
            )
            if noncanonical.returncode == 0 or "noncanonical" not in noncanonical.stderr.lower():
                raise RuntimeError("archive query accepted a noncanonical segment name")

            corrupt_session = os.path.join(root, "corrupt-query-session")
            shutil.copytree(session, corrupt_session)
            corrupt_segment = sorted(glob.glob(os.path.join(corrupt_session, "events-*.jsonl.gz")))[0]
            with gzip.open(corrupt_segment, "rt", encoding="utf-8") as stream:
                corrupt_lines = stream.readlines()
            if len(corrupt_lines) < 2:
                raise RuntimeError("archive query corruption fixture lacks an observation")
            corrupt_lines[1] = "not-json\n"
            with gzip.open(corrupt_segment, "wt", encoding="utf-8") as stream:
                stream.writelines(corrupt_lines)
            partial_output = os.path.join(root, "partial-query.jsonl")
            corrupt_query = subprocess.run(
                [binary, "archive", "query", "--no-config", corrupt_session,
                 "--limit", "10", "--output", partial_output],
                text=True, capture_output=True,
            )
            if corrupt_query.returncode == 0 or os.path.exists(partial_output):
                raise RuntimeError("failed archive query published a partial output file")

            victim = os.path.join(root, "query-victim.txt")
            with open(victim, "w", encoding="utf-8") as stream:
                stream.write("unchanged\n")
            symlink_output = os.path.join(root, "query-symlink.jsonl")
            os.symlink(victim, symlink_output)
            symlink_query = subprocess.run(
                [binary, "archive", "query", "--no-config", session,
                 "--limit", "1", "--output", symlink_output],
                text=True, capture_output=True,
            )
            if symlink_query.returncode == 0:
                raise RuntimeError("archive query followed an existing output symlink")
            if open(victim, "r", encoding="utf-8").read() != "unchanged\n":
                raise RuntimeError("archive query modified a symlink target")

            permissive_output = os.path.join(root, "permissive-umask-query.jsonl")
            old_umask = os.umask(0)
            try:
                permissive = subprocess.run(
                    [binary, "archive", "query", "--no-config", session,
                     "--limit", "1", "--output", permissive_output],
                    text=True, capture_output=True,
                )
            finally:
                os.umask(old_umask)
            if permissive.returncode != 0 or (os.stat(permissive_output).st_mode & 0o777) != 0o600:
                raise RuntimeError("archive query output was not atomically created mode 0600")

            private_key = os.path.join(root, "private.pem")
            public_key = os.path.join(root, "public.pem")
            baseline = os.path.join(root, "test.rescue-baseline.json")
            subprocess.run(
                [binary, "baseline", "keygen", "--no-config", "--private", private_key,
                 "--public", public_key], check=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            fixture_helper = os.path.join(os.path.dirname(binary), "build", "make-baseline-fixture")
            subprocess.run(
                [fixture_helper, baseline], check=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [binary, "baseline", "approve", "--no-config", baseline,
                 "--key", private_key], check=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            subprocess.run(
                [binary, "baseline", "verify", "--no-config", baseline,
                 "--key", public_key], check=True, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            signed_report_path, report, _ = run_terminal(
                binary,
                ["--no-config", "--collector", "direct", "--refresh", "50", "--report-dir", signed_reports,
                 "--baseline", baseline, "--key", public_key, "--strict-baseline",
                 "--evidence-key", private_key],
                signed_reports,
            )
            require(report, ["SIGNED/VALID", "skipped; signed baseline loaded",
                             "Baseline signer key ID", "Baseline UUID",
                             "Baseline schema", "Signed persistence policy",
                             "Approved persistence entries",
                             "Persistence and package integrity",
                             "Bounded incident correlation", "Report evidence bundle"])
            evidence_path = signed_report_path + ".evidence.index.json"
            if not os.path.isfile(evidence_path):
                raise RuntimeError("signed segmented evidence index was not created")
            verified = subprocess.run(
                [binary, "evidence", "verify-index", evidence_path, "--key", public_key],
                text=True, capture_output=True,
            )
            if verified.returncode != 0 or "SIGNED/VALID INDEX" not in verified.stdout:
                raise RuntimeError("signed segmented evidence did not verify: " + verified.stderr)

            tampered = os.path.join(root, "tampered.rescue-baseline.json")
            data = open(baseline, "r", encoding="utf-8").read()
            marker = '"policy":"operator-approved"'
            if marker not in data:
                raise RuntimeError("could not locate tamper marker")
            open(tampered, "w", encoding="utf-8").write(
                data.replace(marker, '"policy":"operator-tampered"', 1)
            )
            _, report, _ = run_terminal(
                binary,
                ["--no-config", "--collector", "direct", "--calibration", "1", "--refresh", "50",
                 "--report-dir", invalid_reports, "--baseline", tampered,
                 "--key", public_key],
                invalid_reports,
            )
            require(report, ["SIGNED/INVALID -&gt; EPHEMERAL",
                             "Persistent baseline rejected; using ephemeral fallback"])

            failed = subprocess.run(
                [binary, "--no-config", "--collector", "direct", "--baseline", tampered, "--key", public_key,
                 "--strict-baseline"], text=True, capture_output=True,
            )
            if failed.returncode != 2 or "Strict baseline validation failed" not in failed.stderr:
                raise RuntimeError("strict invalid-baseline startup did not fail as expected")
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Rescue integration test failed: {error}", file=sys.stderr)
        return 1

    print("Rescue pseudo-terminal and signed-baseline integration tests passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
