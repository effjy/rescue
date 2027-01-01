#!/usr/bin/env python3
"""Live Rescue 0.7.8 Unexpected Kernel Module Explanation Obligation v1 regression.

The reviewer container does not expose /proc/modules. This test therefore uses a tiny
validation-only LD_PRELOAD interposer, compiled into a temporary directory, to redirect
only /proc/modules reads for the Rescue process. No interposer source/binary is release
runtime content and the production collector/read path remains unchanged.
"""

from __future__ import annotations

import glob
import json
import os
import pty
import select
import signal
import subprocess
import sys
import tempfile
import textwrap
import time

INTERPOSER = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int (*open_fn)(const char*, int, ...);
typedef int (*openat_fn)(int, const char*, int, ...);
typedef FILE* (*fopen_fn)(const char*, const char*);

static const char* redirected(const char* path) {
    const char* fake = getenv("RESCUE_VALIDATION_PROC_MODULES");
    if (path != NULL && fake != NULL && strcmp(path, "/proc/modules") == 0) return fake;
    return path;
}

static mode_t mode_from_args(int flags, va_list args) {
    if ((flags & O_CREAT) != 0) return (mode_t)va_arg(args, int);
    return (mode_t)0;
}

int open(const char* path, int flags, ...) {
    static open_fn real_open = NULL;
    if (real_open == NULL) real_open = (open_fn)dlsym(RTLD_NEXT, "open");
    va_list args;
    va_start(args, flags);
    mode_t mode = mode_from_args(flags, args);
    va_end(args);
    if ((flags & O_CREAT) != 0) return real_open(redirected(path), flags, mode);
    return real_open(redirected(path), flags);
}

int open64(const char* path, int flags, ...) {
    static open_fn real_open64 = NULL;
    if (real_open64 == NULL) real_open64 = (open_fn)dlsym(RTLD_NEXT, "open64");
    va_list args;
    va_start(args, flags);
    mode_t mode = mode_from_args(flags, args);
    va_end(args);
    if ((flags & O_CREAT) != 0) return real_open64(redirected(path), flags, mode);
    return real_open64(redirected(path), flags);
}

int openat(int dirfd, const char* path, int flags, ...) {
    static openat_fn real_openat = NULL;
    if (real_openat == NULL) real_openat = (openat_fn)dlsym(RTLD_NEXT, "openat");
    va_list args;
    va_start(args, flags);
    mode_t mode = mode_from_args(flags, args);
    va_end(args);
    if ((flags & O_CREAT) != 0) return real_openat(dirfd, redirected(path), flags, mode);
    return real_openat(dirfd, redirected(path), flags);
}

int openat64(int dirfd, const char* path, int flags, ...) {
    static openat_fn real_openat64 = NULL;
    if (real_openat64 == NULL) real_openat64 = (openat_fn)dlsym(RTLD_NEXT, "openat64");
    va_list args;
    va_start(args, flags);
    mode_t mode = mode_from_args(flags, args);
    va_end(args);
    if ((flags & O_CREAT) != 0) return real_openat64(dirfd, redirected(path), flags, mode);
    return real_openat64(dirfd, redirected(path), flags);
}

FILE* fopen(const char* path, const char* mode) {
    static fopen_fn real_fopen = NULL;
    if (real_fopen == NULL) real_fopen = (fopen_fn)dlsym(RTLD_NEXT, "fopen");
    return real_fopen(redirected(path), mode);
}

FILE* fopen64(const char* path, const char* mode) {
    static fopen_fn real_fopen64 = NULL;
    if (real_fopen64 == NULL) real_fopen64 = (fopen_fn)dlsym(RTLD_NEXT, "fopen64");
    return real_fopen64(redirected(path), mode);
}
'''


def run(command: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, env=env)


def run_watch(binary: str, arguments: list[str], report_dir: str,
              env: dict[str, str], fake_modules: str) -> tuple[str, str]:
    pid, fd = pty.fork()
    if pid == 0:
        child_env = dict(env)
        child_env.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], child_env)

    output = bytearray()
    started = time.monotonic()
    removed_unexpected = False
    sent_report = False
    sent_stop = False
    status = None
    try:
        while time.monotonic() - started < 22.0:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            elapsed = time.monotonic() - started
            # Initial integrity scan sees rescue_surprise_mod. Remove it after the
            # first 5-second integrity interval so a later scan explicitly closes
            # the source finding. Sticky debt must remain retained/current=false.
            if elapsed >= 6.0 and not removed_unexpected:
                with open(fake_modules, "w", encoding="utf-8") as handle:
                    handle.write("rescue_baseline_mod 0 0 - Live 0x0\n")
                removed_unexpected = True
            if elapsed >= 12.0 and removed_unexpected and not sent_report:
                os.write(fd, b"R")
                sent_report = True
            if elapsed >= 14.0 and sent_report and not sent_stop:
                os.write(fd, b"qs")
                sent_stop = True

            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, signal.SIGTERM)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("unexpected-kernel-module watch timed out")
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
        raise RuntimeError("Rescue did not exit cleanly: " + output.decode(errors="replace"))
    reports = glob.glob(os.path.join(report_dir, "rescue-report-*.html"))
    sessions = glob.glob(os.path.join(report_dir, "rescue-session-*"))
    if len(reports) != 1 or len(sessions) != 1:
        raise RuntimeError(
            f"expected one report/session, got reports={len(reports)} sessions={len(sessions)}"
        )
    return reports[0], sessions[0]


def main() -> int:
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./rescue")
    collector_binary = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "./rescue-collector")
    collector_process = None
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-unexpected-kernel-module-") as root:
            interposer_c = os.path.join(root, "proc_modules_interposer.c")
            interposer_so = os.path.join(root, "proc_modules_interposer.so")
            fake_modules = os.path.join(root, "modules")
            private_key = os.path.join(root, "private.pem")
            public_key = os.path.join(root, "public.pem")
            baseline = os.path.join(root, "baseline.json")
            report_dir = os.path.join(root, "reports")
            config_path = os.path.join(root, "rescue.conf")
            os.mkdir(report_dir)

            with open(interposer_c, "w", encoding="utf-8") as handle:
                handle.write(textwrap.dedent(INTERPOSER))
            compile_result = subprocess.run(
                ["cc", "-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror",
                 interposer_c, "-ldl", "-o", interposer_so],
                text=True, capture_output=True,
            )
            if compile_result.returncode != 0:
                raise RuntimeError("validation interposer compile failed: " + compile_result.stderr)

            with open(fake_modules, "w", encoding="utf-8") as handle:
                handle.write("rescue_baseline_mod 0 0 - Live 0x0\n")

            env = dict(os.environ)
            env["LD_PRELOAD"] = interposer_so
            env["RESCUE_VALIDATION_PROC_MODULES"] = fake_modules

            if os.geteuid() != 0:
                print("Unexpected Kernel Module integration SKIPPED: verified root collector requires UID 0")
                return 0
            collector_socket = os.path.join(root, "collector.sock")
            with open(config_path, "w", encoding="utf-8") as handle:
                handle.write("[collector]\nsocket = " + collector_socket + "\n")
            collector_process = subprocess.Popen(
                [collector_binary, "--socket", collector_socket, "--socket-group", "root",
                 "--socket-mode", "0666", "--idle-exit-ms", "0"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env,
            )
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline and not os.path.exists(collector_socket):
                if collector_process.poll() is not None:
                    raise RuntimeError("validation collector exited: " +
                                       (collector_process.stderr.read()
                                        if collector_process.stderr else ""))
                time.sleep(0.02)
            if not os.path.exists(collector_socket):
                raise RuntimeError("validation collector socket did not appear")

            for command in [
                [binary, "baseline", "keygen", "--no-config", "--private", private_key,
                 "--public", public_key],
                [binary, "baseline", "create", "--config", config_path, "--calibration", "1",
                 "--portable", "--output", baseline],
                [binary, "baseline", "approve", "--no-config", baseline, "--key", private_key],
                [binary, "baseline", "verify", "--no-config", baseline, "--key", public_key],
            ]:
                result = run(command, env)
                if result.returncode != 0:
                    raise RuntimeError("command failed: " + " ".join(command) + "\n" + result.stderr)

            baseline_data = json.load(open(baseline, "r", encoding="utf-8"))
            modules = baseline_data.get("payload", {}).get("inventory", {}).get("modules", [])
            if modules != ["rescue_baseline_mod"]:
                raise RuntimeError(f"validation baseline module fixture drifted: {modules}")

            with open(fake_modules, "w", encoding="utf-8") as handle:
                handle.write("rescue_baseline_mod 0 0 - Live 0x0\n")
                handle.write("rescue_surprise_mod 0 0 - Live 0x0\n")

            report_path, session = run_watch(
                binary,
                ["--no-config", "--collector", "direct", "--refresh", "50",
                 "--report-dir", report_dir, "--baseline", baseline, "--key", public_key,
                 "--strict-baseline"],
                report_dir, env, fake_modules,
            )
            report = open(report_path, "r", encoding="utf-8").read()
            for required in [
                "Effect Obligation Ledger v1",
                "unexpected-kernel-module-outside-baseline",
                "module-baseline-expectation",
                "module-load-provenance",
                "unexplainedness-not-malware-probability",
                "malware_probability=not_claimed",
                "authorization_state=not_implemented",
                "automatic_enforcement=none",
            ]:
                if required not in report:
                    raise RuntimeError("report missing unexpected-kernel-module contract: " + required)

            queried = run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "effect-obligation", "--limit", "3000"],
                env,
            )
            if queried.returncode != 0:
                raise RuntimeError("kernel-module archive query failed: " + queried.stderr)
            records = [json.loads(line) for line in queried.stdout.splitlines()
                       if line.strip().startswith("{")]
            module_records = []
            for record in records:
                attributes = record.get("attributes", {})
                if attributes.get("effect_class") != "unexpected-kernel-module-outside-baseline":
                    continue
                if attributes.get("effect_key") != "module:rescue_surprise_mod":
                    continue
                module_records.append(attributes)
                if attributes.get("facet_module-baseline-expectation_state") != "failed":
                    raise RuntimeError("kernel-module baseline-expectation facet drifted")
                if attributes.get("facet_module-load-provenance_state") != "unsupported":
                    raise RuntimeError("kernel-module load-provenance facet drifted")
                if attributes.get("effect_debt_interpretation") != \
                        "unexplainedness-not-malware-probability":
                    raise RuntimeError("kernel-module debt interpretation drifted")
                if attributes.get("malware_probability") != "not_claimed" or \
                        attributes.get("entity_guilt") != "not_claimed":
                    raise RuntimeError("kernel-module debt was converted into guilt/probability")
                if attributes.get("authorization_state") != "not_implemented" or \
                        attributes.get("automatic_enforcement") != "none":
                    raise RuntimeError("kernel-module obligation unexpectedly claims authority")

            if not module_records:
                raise RuntimeError("no exact unexpected-kernel-module transition was archived")
            if not any(a.get("obligation_state") == "unresolved-debt" and
                       a.get("debt_active") == "true" and a.get("debt_class") == "sticky" and
                       a.get("current") == "true" for a in module_records):
                raise RuntimeError("unexpected kernel module never entered current sticky debt")
            if not any(a.get("obligation_state") == "unresolved-debt" and
                       a.get("debt_active") == "true" and a.get("debt_class") == "sticky" and
                       a.get("current") == "false" for a in module_records):
                raise RuntimeError("module disappearance erased sticky unexplainedness debt")

            collector_process.terminate()
            collector_process.wait(timeout=3.0)
            collector_process = None

    except (OSError, RuntimeError, json.JSONDecodeError, subprocess.TimeoutExpired) as error:
        if collector_process is not None:
            collector_process.terminate()
            try:
                collector_process.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                collector_process.kill()
                collector_process.wait(timeout=3.0)
        print(f"Unexpected Kernel Module Explanation Obligation integration failed: {error}",
              file=sys.stderr)
        return 1

    print("Unexpected Kernel Module Explanation Obligation live integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
