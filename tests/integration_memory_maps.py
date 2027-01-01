#!/usr/bin/env python3
"""Exercise live writable+executable memory detection and report/archive surfaces."""
from __future__ import annotations

import glob
import json
import os
import pty
import select
import shutil
import signal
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


def terminate_related(marker: str) -> None:
    listing = subprocess.run(["ps", "-eo", "pid=,args="], text=True, capture_output=True)
    for line in listing.stdout.splitlines():
        if marker not in line or "integration_memory_maps.py" in line:
            continue
        try:
            pid = int(line.strip().split(None, 1)[0])
            os.kill(pid, signal.SIGTERM)
        except (ValueError, ProcessLookupError, PermissionError):
            pass


def main() -> int:
    rescue = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    with tempfile.TemporaryDirectory(prefix="rescue-memory-maps-") as root:
        socket_path = os.path.join(root, "collector.sock")
        reports = os.path.join(root, "reports")
        runtime = os.path.join(root, "runtime")
        os.mkdir(reports)
        os.mkdir(runtime, 0o700)

        generic_source = os.path.join(root, "generic-wx.c")
        generic_binary = os.path.join(root, "generic-wx")
        with open(generic_source, "w", encoding="utf-8") as output_file:
            output_file.write(
                "#include <sys/mman.h>\n#include <stdio.h>\n#include <unistd.h>\n"
                "int main(void) { void *p = mmap(NULL, 131072, "
                "PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0); "
                "if (p == MAP_FAILED) return 2; printf(\"%d\\n\", getpid()); "
                "fflush(stdout); sleep(20); return 0; }\n")
        subprocess.run(["cc", generic_source, "-o", generic_binary], check=True)

        ffi_source = os.path.join(root, "ffi-wx.c")
        ffi_binary = os.path.join(root, "ffi-wx")
        with open(ffi_source, "w", encoding="utf-8") as output_file:
            output_file.write(
                "#include <dlfcn.h>\n#include <sys/mman.h>\n#include <stdio.h>\n#include <unistd.h>\n"
                "int main(void) { void *ffi = dlopen(\"libffi.so.8\", RTLD_NOW|RTLD_LOCAL); "
                "void *gobj = dlopen(\"libgobject-2.0.so.0\", RTLD_NOW|RTLD_LOCAL); "
                "if (!ffi || !gobj) return 3; void *p = mmap(NULL, 4096, "
                "PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0); "
                "if (p == MAP_FAILED) return 2; printf(\"%d\\n\", getpid()); "
                "fflush(stdout); sleep(20); return 0; }\n")
        subprocess.run(["cc", ffi_source, "-ldl", "-o", ffi_binary], check=True)

        environment = {
            **os.environ,
            "TERM": os.environ.get("TERM", "xterm-256color"),
            "XDG_RUNTIME_DIR": runtime,
        }
        collector = subprocess.Popen(
            [collector_binary, "--allow-non-root", "--socket", socket_path,
             "--socket-group", "", "--socket-mode", "0600"],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )
        fixtures: list[subprocess.Popen[str]] = []
        terminal_pid: int | None = None
        terminal_fd: int | None = None
        output = bytearray()
        status: int | None = None
        try:
            wait_for_socket(socket_path, collector)
            terminal_pid, terminal_fd = pty.fork()
            if terminal_pid == 0:
                args = [rescue, "--no-config", "--calibration", "1", "--refresh", "50",
                        "--report-dir", reports, "--collector", "socket",
                        "--collector-socket", socket_path, "--require-collector",
                        "--allow-unprivileged-collector"]
                os.execve(rescue, args, environment)

            # PTY readability can race a large ncurses redraw between select() and
            # read(). Keep the master nonblocking so the integration deadline, not
            # a transient read race, governs the test. Semantic report/archive
            # assertions below are unchanged.
            os.set_blocking(terminal_fd, False)

            calibration_deadline = time.monotonic() + 2.5
            while time.monotonic() < calibration_deadline:
                readable, _, _ = select.select([terminal_fd], [], [], 0.1)
                if readable:
                    try:
                        output.extend(os.read(terminal_fd, 65536))
                    except OSError:
                        pass

            writable_fixture = subprocess.Popen(
                [generic_binary], text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=environment)
            fixtures.append(writable_fixture)
            writable_pid = (writable_fixture.stdout.readline().strip()
                            if writable_fixture.stdout else "")
            if not writable_pid.isdigit():
                raise RuntimeError("writable+executable fixture did not report its PID")

            ffi_fixture = subprocess.Popen(
                [ffi_binary], text=True, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, env=environment)
            fixtures.append(ffi_fixture)
            ffi_pid = (ffi_fixture.stdout.readline().strip() if ffi_fixture.stdout else "")
            if not ffi_pid.isdigit():
                raise RuntimeError("libffi-context W+X fixture did not report its PID")

            memfd_code = (
                "import mmap,os,time; "
                "f=os.memfd_create('rescue-integration-memfd',0); os.ftruncate(f,4096); "
                "m=mmap.mmap(f,4096,flags=mmap.MAP_PRIVATE,"
                "prot=mmap.PROT_READ|mmap.PROT_EXEC); "
                "print(os.getpid(),flush=True); time.sleep(20)"
            )
            memfd_fixture = subprocess.Popen(
                [sys.executable, "-c", memfd_code], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
            fixtures.append(memfd_fixture)
            memfd_pid = (memfd_fixture.stdout.readline().strip()
                         if memfd_fixture.stdout else "")
            if not memfd_pid.isdigit():
                raise RuntimeError("memfd fixture did not report its PID")

            deleted_code = (
                "import mmap,os,tempfile,time; "
                "f,p=tempfile.mkstemp(prefix='rescue-integration-deleted-'); "
                "os.ftruncate(f,4096); "
                "m=mmap.mmap(f,4096,flags=mmap.MAP_PRIVATE,"
                "prot=mmap.PROT_READ|mmap.PROT_EXEC); os.unlink(p); "
                "print(os.getpid(),flush=True); time.sleep(20)"
            )
            deleted_fixture = subprocess.Popen(
                [sys.executable, "-c", deleted_code], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment)
            fixtures.append(deleted_fixture)
            deleted_pid = (deleted_fixture.stdout.readline().strip()
                            if deleted_fixture.stdout else "")
            if not deleted_pid.isdigit():
                raise RuntimeError("deleted-file fixture did not report its PID")

            # 0.4.5 Executable Identity Continuity: atomically replace the
            # pathname of a still-running exact-identity process. The old mapped
            # image stays alive while the filesystem path now names a new inode.
            original_link = os.path.join(root, "generic-wx-original-object")
            os.link(generic_binary, original_link)
            replacement_binary = os.path.join(root, "generic-wx-replacement")
            shutil.copy2(generic_binary, replacement_binary)
            old_inode = os.stat(generic_binary).st_ino
            if os.stat(original_link).st_ino != old_inode:
                raise RuntimeError("executable identity fixture hard link did not preserve original object")
            replacement_inode = os.stat(replacement_binary).st_ino
            if old_inode == replacement_inode:
                raise RuntimeError("executable identity replacement fixture did not create a distinct inode")
            os.replace(replacement_binary, generic_binary)
            if os.stat(generic_binary).st_ino != replacement_inode:
                raise RuntimeError("executable identity replacement fixture was not installed atomically")

            detection_deadline = time.monotonic() + 12.0
            while time.monotonic() < detection_deadline:
                readable, _, _ = select.select([terminal_fd], [], [], 0.1)
                if readable:
                    try:
                        output.extend(os.read(terminal_fd, 65536))
                    except OSError:
                        pass
                if collector.poll() is not None:
                    out, err = collector.communicate()
                    raise RuntimeError(f"collector exited during memory test: {out} {err}")

            os.write(terminal_fd, b"R")
            time.sleep(1.0)

            # Restore the original executable object while the same exact process
            # continues running. This must produce a temporal graph resolved-seam
            # transition, not a new process identity or a suppressed history.
            os.replace(original_link, generic_binary)
            if os.stat(generic_binary).st_ino != old_inode:
                raise RuntimeError("executable identity original object was not restored atomically")
            resolution_deadline = time.monotonic() + 12.0
            while time.monotonic() < resolution_deadline:
                readable, _, _ = select.select([terminal_fd], [], [], 0.1)
                if readable:
                    try:
                        output.extend(os.read(terminal_fd, 65536))
                    except OSError:
                        pass
                if collector.poll() is not None:
                    out, err = collector.communicate()
                    raise RuntimeError(f"collector exited during temporal graph resolution test: {out} {err}")

            # Re-offer the quit/save key pair while waiting. A full collector-backed
            # refresh can legitimately take longer than the old fixed 500 ms gap;
            # repeated `qs` preserves the exact user action while avoiding a timing
            # dependency on one refresh boundary.
            exit_deadline = time.monotonic() + 18.0
            next_quit_offer = 0.0
            while time.monotonic() < exit_deadline:
                now = time.monotonic()
                if now >= next_quit_offer:
                    try:
                        os.write(terminal_fd, b"qs")
                    except OSError:
                        pass
                    next_quit_offer = now + 1.0
                readable, _, _ = select.select([terminal_fd], [], [], 0.1)
                if readable:
                    try:
                        output.extend(os.read(terminal_fd, 65536))
                    except OSError:
                        pass
                finished, candidate = os.waitpid(terminal_pid, os.WNOHANG)
                if finished == terminal_pid:
                    status = candidate
                    break
            if status is None:
                raise RuntimeError("Rescue did not stop after executable-memory test")
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise RuntimeError("Rescue exited unsuccessfully: " + output.decode(errors="replace"))

            report_paths = glob.glob(os.path.join(reports, "rescue-report-*.html"))
            if len(report_paths) != 1:
                raise RuntimeError(f"expected one report, found {len(report_paths)}")
            report = open(report_paths[0], encoding="utf-8").read()
            required = [
                "Rescue 0.7.18",
                "Executable memory mappings",
                "Executable-memory backend",
                f"Confirmed writable+executable memory in PID {writable_pid}",
                f"Confirmed writable+executable memory in PID {ffi_pid}",
                "plausible libffi runtime trampoline context (origin unproven)",
                f"Deleted file remains executable-mapped in PID {deleted_pid}",
                "rescue-integration-memfd",
                "writable+executable=",
                "Expected JIT W+X retained:",
                "Non-JIT W+X findings retained:",
                "Executable identity continuity",
                f"PID {writable_pid}<br>start_ticks=",
                "path-replaced",
                "Temporal Consistency Graph v1",
                "Executable-Memory Provenance Continuity v1",
                "Execution Provenance Epoch v1",
                "execution-provenance-epoch-v1",
                "exact-principal-provenance-epoch-v1",
                "observer_version_not_complete_process_history",
                "binding_primitive_not_authorization",
                "executable-memory-provenance-continuity-v1",
                "suspicious-executable-memory-principal-coherence-v1",
                "provenance_coherence_evidence_not_benignity_verdict",
                "context_only_not_allocation_origin_proof",
                "principal-divergence",
                "temporal-consistency-graph-v1",
                "executable-object-seam-v1",
                "object-divergence",
                "running executable mapping object differs from the object currently reachable at its pathname",
                "rwx",
            ]
            missing = [value for value in required if value not in report]
            if missing:
                raise RuntimeError(f"memory report missing expected content: {missing}")
            if f"Deleted file remains executable-mapped in PID {memfd_pid}" in report:
                raise RuntimeError("ordinary executable memfd was misclassified as a deleted file")
            if f"Expected JIT writable+executable memory in PID {writable_pid}" in report:
                raise RuntimeError("generic anonymous W+X was incorrectly treated as expected JIT")

            sessions = glob.glob(os.path.join(reports, "rescue-session-*"))
            if len(sessions) != 1:
                raise RuntimeError(f"expected one finalized session, found {len(sessions)}")
            verified = subprocess.run(
                [rescue, "archive", "verify", "--no-config", sessions[0]],
                text=True, capture_output=True,
            )
            if verified.returncode != 0 or "Archive verification passed" not in verified.stdout:
                raise RuntimeError("memory test archive verification failed: " + verified.stderr)
            queried = subprocess.run(
                [rescue, "archive", "query", "--no-config", sessions[0],
                 "--source", "memory", "--limit", "200"],
                text=True, capture_output=True,
            )
            identity_query = subprocess.run(
                [rescue, "archive", "query", "--no-config", sessions[0],
                 "--source", "executable-identity", "--limit", "100"],
                text=True, capture_output=True,
            )
            provenance_query = subprocess.run(
                [rescue, "archive", "query", "--no-config", sessions[0],
                 "--source", "memory-provenance", "--limit", "100"],
                text=True, capture_output=True,
            )
            # The aggregate checkpoint follows the individual process records.
            # A busy runner can fill 100 slots before our fixture even starts.
            # Keep the archive command's bounded default (10,000 records).
            epoch_query = subprocess.run(
                [rescue, "archive", "query", "--no-config", sessions[0],
                 "--source", "provenance-epoch"],
                text=True, capture_output=True,
            )
            graph_query = subprocess.run(
                [rescue, "archive", "query", "--no-config", sessions[0],
                 "--source", "temporal-graph", "--limit", "100"],
                text=True, capture_output=True,
            )
            if identity_query.returncode != 0 or \
                    '"continuity_state":"path-replaced"' not in identity_query.stdout or \
                    f'"pid":{writable_pid}' not in identity_query.stdout or \
                    '"procfs_independence":"corroborating_not_independent"' not in identity_query.stdout:
                raise RuntimeError("executable identity path replacement was not preserved in the finalized archive: " +
                                   (identity_query.stderr or "unexpected record contents"))
            if provenance_query.returncode != 0 or \
                    '"memory_provenance_model":"executable-memory-provenance-continuity-v1"' not in provenance_query.stdout or \
                    '"invariant":"suspicious-executable-memory-principal-coherence-v1"' not in provenance_query.stdout or \
                    '"memory_provenance_transition":"entered-principal-divergence"' not in provenance_query.stdout or \
                    '"memory_provenance_state":"principal-divergence"' not in provenance_query.stdout or \
                    '"memory_provenance_transition":"principal-divergence-resolved"' not in provenance_query.stdout or \
                    '"memory_provenance_state":"coherent"' not in provenance_query.stdout or \
                    '"runtime_context_interpretation":"context_only_not_allocation_origin_proof"' not in provenance_query.stdout or \
                    '"benignity_verdict":"not_claimed"' not in provenance_query.stdout or \
                    f'"pid":{writable_pid}' not in provenance_query.stdout or \
                    '"memory_provenance_checkpoint":"true"' not in provenance_query.stdout:
                raise RuntimeError("Executable-Memory Provenance transition/checkpoint was not preserved in the finalized archive: " +
                                   (provenance_query.stderr or "unexpected record contents"))

            if epoch_query.returncode != 0 or \
                    '"provenance_epoch_model":"execution-provenance-epoch-v1"' not in epoch_query.stdout or \
                    '"invariant":"exact-principal-provenance-epoch-v1"' not in epoch_query.stdout or \
                    '"provenance_epoch_transition":"epoch-advanced"' not in epoch_query.stdout or \
                    '"changed_components":"' not in epoch_query.stdout or \
                    'executable-identity' not in epoch_query.stdout or \
                    '"authorization_state":"not_implemented"' not in epoch_query.stdout or \
                    '"authorization_interpretation":"binding_primitive_not_authorization"' not in epoch_query.stdout or \
                    f'"pid":{writable_pid}' not in epoch_query.stdout or \
                    '"provenance_epoch_checkpoint":"true"' not in epoch_query.stdout:
                raise RuntimeError("Execution Provenance Epoch transition/checkpoint was not preserved in the finalized archive: " +
                                   (epoch_query.stderr or "unexpected record contents"))

            if graph_query.returncode != 0 or \
                    '"graph_model":"temporal-consistency-graph-v1"' not in graph_query.stdout or \
                    '"invariant":"executable-object-seam-v1"' not in graph_query.stdout or \
                    '"graph_transition":"entered-seam"' not in graph_query.stdout or \
                    '"seam_state":"object-divergence"' not in graph_query.stdout or \
                    '"graph_transition":"resolved-seam"' not in graph_query.stdout or \
                    '"seam_state":"coherent"' not in graph_query.stdout or \
                    f'"pid":{writable_pid}' not in graph_query.stdout or \
                    '"graph_checkpoint":"true"' not in graph_query.stdout:
                raise RuntimeError("Temporal Consistency Graph seam/checkpoint was not preserved in the finalized archive: " +
                                   (graph_query.stderr or "unexpected record contents"))

            expected_signals = [
                '"memory_signal":"writable_executable"',
                '"runtime_context":"libffi_ffi_trampoline_candidate"',
                '"runtime_attribution":"plausible_not_proven"',
                '"memory_signal":"deleted_executable_mapping"',
            ]
            missing_signals = [value for value in expected_signals
                               if value not in queried.stdout]
            if queried.returncode != 0 or missing_signals:
                raise RuntimeError("memory signals were not preserved in the finalized archive: " +
                                   str(missing_signals))

            memory_observations = []
            for line in queried.stdout.splitlines():
                try:
                    candidate = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(candidate, dict):
                    memory_observations.append(candidate)

            def finding_for(pid: int) -> dict:
                for observation in memory_observations:
                    if observation.get("pid") != pid:
                        continue
                    attrs = observation.get("attributes", {})
                    if attrs.get("memory_signal") == "writable_executable" and \
                            attrs.get("finding_state") == "active":
                        return observation
                raise RuntimeError(f"missing W+X finding observation for PID {pid}")

            generic_observation = finding_for(int(writable_pid))
            generic_attrs = generic_observation.get("attributes", {})
            if generic_observation.get("severity") != "MEDIUM":
                raise RuntimeError("generic W+X finding severity changed")
            if generic_attrs.get("runtime_attribution") != "not_attributed" or \
                    "runtime_context" in generic_attrs:
                raise RuntimeError("over-bound generic W+X was incorrectly given runtime context")

            ffi_observation = finding_for(int(ffi_pid))
            ffi_attrs = ffi_observation.get("attributes", {})
            if ffi_observation.get("severity") != "MEDIUM":
                raise RuntimeError("libffi-context W+X finding was incorrectly downgraded")
            if ffi_attrs.get("runtime_attribution") != "plausible_not_proven" or \
                    ffi_attrs.get("runtime_context") != "libffi_ffi_trampoline_candidate":
                raise RuntimeError("libffi-context W+X did not preserve bounded attribution context")
        finally:
            if terminal_fd is not None:
                try:
                    os.close(terminal_fd)
                except OSError:
                    pass
            if terminal_pid is not None and status is None:
                try:
                    os.kill(terminal_pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                cleanup_deadline = time.monotonic() + 2.0
                while time.monotonic() < cleanup_deadline:
                    try:
                        finished, _ = os.waitpid(terminal_pid, os.WNOHANG)
                    except ChildProcessError:
                        finished = terminal_pid
                    if finished == terminal_pid:
                        break
                    time.sleep(0.05)
                else:
                    try:
                        os.kill(terminal_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    try:
                        os.waitpid(terminal_pid, 0)
                    except ChildProcessError:
                        pass
            for fixture in fixtures:
                fixture.terminate()
                try:
                    fixture.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    fixture.kill()
                    fixture.communicate()
            collector.terminate()
            try:
                collector.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                collector.kill()
                collector.communicate()
            terminate_related(root)
    print("Executable-memory live integration passed.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"Executable-memory integration failed: {error}", file=sys.stderr)
        raise SystemExit(1)
