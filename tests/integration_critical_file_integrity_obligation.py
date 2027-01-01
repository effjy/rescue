#!/usr/bin/env python3
"""Live Rescue 0.7.13 Critical File Integrity Explanation Obligation v1 regression.

This test uses a validation-only LD_PRELOAD interposer to redirect only
/etc/ld.so.preload for the Rescue process to a temporary regular file. The
interposer remains outside release runtime behavior; it exists solely to exercise
an already-existing critical-file fingerprint finding without modifying host /etc.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
import pty
import select
import signal
import stat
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
#include <sys/stat.h>

typedef int (*open_fn)(const char*, int, ...);
typedef int (*openat_fn)(int, const char*, int, ...);
typedef FILE* (*fopen_fn)(const char*, const char*);
typedef int (*lstat_fn)(const char*, struct stat*);

static const char* redirected(const char* path) {
    const char* fake = getenv("RESCUE_VALIDATION_LDSO_PRELOAD");
    if (path != NULL && fake != NULL && strcmp(path, "/etc/ld.so.preload") == 0) return fake;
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

int lstat(const char* path, struct stat* status) {
    static lstat_fn real_lstat = NULL;
    if (real_lstat == NULL) real_lstat = (lstat_fn)dlsym(RTLD_NEXT, "lstat");
    return real_lstat(redirected(path), status);
}
'''


def run(command: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, text=True, capture_output=True, env=env)


def run_watch(binary: str, arguments: list[str], report_dir: str,
              env: dict[str, str], fake_file: str, baseline_content: str, baseline_mtime_ns: int) -> tuple[str, str]:
    pid, fd = pty.fork()
    if pid == 0:
        child_env = dict(env)
        child_env.setdefault("TERM", "xterm-256color")
        os.execve(binary, [binary, *arguments], child_env)

    output = bytearray()
    started = time.monotonic()
    restored = False
    sent_report = False
    sent_stop = False
    status = None
    try:
        while time.monotonic() - started < 24.0:
            readable, _, _ = select.select([fd], [], [], 0.1)
            if readable:
                try:
                    output.extend(os.read(fd, 65536))
                except OSError:
                    pass
            elapsed = time.monotonic() - started
            # Initial integrity scan sees drift. Restore the approved bytes after the
            # next integrity interval. Sticky unexplainedness must remain retained
            # current=false rather than disappear with the source finding.
            if elapsed >= 6.5 and not restored:
                with open(fake_file, "w", encoding="utf-8") as handle:
                    handle.write(baseline_content)
                os.utime(fake_file, ns=(baseline_mtime_ns, baseline_mtime_ns))
                restored = True
            if elapsed >= 13.0 and restored and not sent_report:
                os.write(fd, b"R")
                sent_report = True
            if elapsed >= 15.0 and sent_report and not sent_stop:
                os.write(fd, b"qs")
                sent_stop = True

            finished, candidate = os.waitpid(pid, os.WNOHANG)
            if finished == pid:
                status = candidate
                break
        if status is None:
            os.kill(pid, signal.SIGTERM)
            _, status = os.waitpid(pid, 0)
            raise RuntimeError("critical-file watch timed out")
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
    try:
        with tempfile.TemporaryDirectory(prefix="rescue-critical-file-obligation-") as root:
            interposer_c = os.path.join(root, "critical_file_interposer.c")
            interposer_so = os.path.join(root, "critical_file_interposer.so")
            fake_file = os.path.join(root, "ld.so.preload")
            private_key = os.path.join(root, "private.pem")
            public_key = os.path.join(root, "public.pem")
            baseline = os.path.join(root, "baseline.json")
            report_dir = os.path.join(root, "reports")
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

            baseline_content = "# rescue validation approved preload fixture\n"
            with open(fake_file, "w", encoding="utf-8") as handle:
                handle.write(baseline_content)
            baseline_mtime_ns = os.stat(fake_file).st_mtime_ns

            env = dict(os.environ)
            env["LD_PRELOAD"] = interposer_so
            env["RESCUE_VALIDATION_LDSO_PRELOAD"] = fake_file

            keygen = [binary, "baseline", "keygen", "--no-config", "--private", private_key,
                      "--public", public_key]
            result = run(keygen, env)
            if result.returncode != 0:
                raise RuntimeError("command failed: " + " ".join(keygen) + "\n" + result.stderr)

            # Since 0.7.12a, authoritative baseline creation intentionally requires the
            # verified UID-0 collector. This live obligation regression is an ordinary
            # non-root test and must not weaken that product invariant merely to create
            # a synthetic baseline. Build the portable unsigned test fixture with the
            # packaged validation helper, inject only the redirected critical-file
            # fingerprint, then exercise the real approve/verify commands.
            fixture_helper = os.path.join(os.path.dirname(binary), "build", "make-baseline-fixture")
            fixture = subprocess.run([fixture_helper, baseline], text=True, capture_output=True, env=env)
            if fixture.returncode != 0:
                raise RuntimeError("baseline fixture helper failed: " + fixture.stderr)

            baseline_data = json.load(open(baseline, "r", encoding="utf-8"))
            fake_stat = os.lstat(fake_file)
            digest = hashlib.sha256(open(fake_file, "rb").read()).hexdigest()
            fingerprint = (
                f"mode={stat.S_IMODE(fake_stat.st_mode):o};uid={fake_stat.st_uid};"
                f"gid={fake_stat.st_gid};size={fake_stat.st_size};mtime={int(fake_stat.st_mtime)};"
                f"sha256={digest}"
            )
            baseline_data["payload"]["inventory"]["critical_hashes"]["/etc/ld.so.preload"] = fingerprint
            with open(baseline, "w", encoding="utf-8") as handle:
                json.dump(baseline_data, handle, separators=(",", ":"))
                handle.write("\n")

            for command in [
                [binary, "baseline", "approve", "--no-config", baseline, "--key", private_key],
                [binary, "baseline", "verify", "--no-config", baseline, "--key", public_key],
            ]:
                result = run(command, env)
                if result.returncode != 0:
                    raise RuntimeError("command failed: " + " ".join(command) + "\n" + result.stderr)

            baseline_data = json.load(open(baseline, "r", encoding="utf-8"))
            critical = baseline_data.get("payload", {}).get("inventory", {}).get("critical_hashes", {})
            approved = critical.get("/etc/ld.so.preload", "")
            if "sha256=" not in approved:
                raise RuntimeError("validation baseline did not fingerprint redirected /etc/ld.so.preload")

            with open(fake_file, "w", encoding="utf-8") as handle:
                handle.write("# rescue validation DRIFTED preload fixture\n/lib/evil-example.so\n")

            report_path, session = run_watch(
                binary,
                ["--no-config", "--collector", "direct", "--refresh", "50",
                 "--report-dir", report_dir, "--baseline", baseline, "--key", public_key,
                 "--strict-baseline"],
                report_dir, env, fake_file, baseline_content, baseline_mtime_ns,
            )
            report = open(report_path, "r", encoding="utf-8").read()
            for required in [
                "Effect Obligation Ledger v1",
                "critical-file-integrity-drift",
                "critical-file-baseline-expectation",
                "critical-file-writer-attribution",
                "unexplainedness-not-malware-probability",
                "malware_probability=not_claimed",
                "authorization_state=not_implemented",
                "automatic_enforcement=none",
            ]:
                if required not in report:
                    raise RuntimeError("report missing critical-file obligation contract: " + required)

            queried = run(
                [binary, "archive", "query", "--no-config", session,
                 "--source", "effect-obligation", "--limit", "3000"],
                env,
            )
            if queried.returncode != 0:
                raise RuntimeError("critical-file archive query failed: " + queried.stderr)
            records = [json.loads(line) for line in queried.stdout.splitlines()
                       if line.strip().startswith("{")]
            file_records = []
            for record in records:
                attributes = record.get("attributes", {})
                if attributes.get("effect_class") != "critical-file-integrity-drift":
                    continue
                if attributes.get("effect_key") != "file:/etc/ld.so.preload":
                    continue
                file_records.append(attributes)
                if attributes.get("principal") != "writer-unattributed":
                    raise RuntimeError("critical-file obligation invented a writer principal")
                if attributes.get("facet_critical-file-baseline-expectation_state") != "failed":
                    raise RuntimeError("critical-file baseline-expectation facet drifted")
                if attributes.get("facet_critical-file-writer-attribution_state") != "unsupported":
                    raise RuntimeError("critical-file writer-attribution facet drifted")
                if attributes.get("effect_debt_interpretation") != \
                        "unexplainedness-not-malware-probability":
                    raise RuntimeError("critical-file debt interpretation drifted")
                if attributes.get("malware_probability") != "not_claimed" or \
                        attributes.get("entity_guilt") != "not_claimed":
                    raise RuntimeError("critical-file debt was converted into guilt/probability")
                if attributes.get("authorization_state") != "not_implemented" or \
                        attributes.get("automatic_enforcement") != "none":
                    raise RuntimeError("critical-file obligation unexpectedly claims authority")

            if not file_records:
                raise RuntimeError("no exact critical-file obligation transition was archived")
            if not any(a.get("obligation_state") == "unresolved-debt" and
                       a.get("debt_active") == "true" and a.get("debt_class") == "sticky" and
                       a.get("current") == "true" for a in file_records):
                raise RuntimeError("critical-file drift never entered current sticky debt")
            if not any(a.get("obligation_state") == "unresolved-debt" and
                       a.get("debt_active") == "true" and a.get("debt_class") == "sticky" and
                       a.get("current") == "false" for a in file_records):
                raise RuntimeError("critical-file restoration erased sticky unexplainedness debt")

    except (OSError, RuntimeError, json.JSONDecodeError) as error:
        print(f"Critical File Integrity Explanation Obligation integration failed: {error}",
              file=sys.stderr)
        return 1

    print("Critical File Integrity Explanation Obligation live integration passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
