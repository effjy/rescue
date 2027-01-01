# Rescue 0.6.1a Validation Record — Sandbox Runtime Probe Semantics Hotfix

Status: **FROZEN RELEASE CANDIDATE / OWNER FIELD APPROVAL PENDING**. No owner approval is implied by this record.

Approved parent: exact OWNER-APPROVED Rescue0.6 — Exact Identity & Release-Contract Hardening v1. Parent tar.gz SHA-256 `dafded28fa5c235d1f60953dcac9d0bcee12722b5b77bf99b73b403b0c557b23`.

Superseded unapproved candidate: exact Rescue0.6.1 — Collector Runtime Sandbox v1. Its delivered archives are historical field-failed candidate evidence and are never replaced or relabeled.

## Field trigger and root cause

The owner's first native `sudo make check-root` run of frozen0.6.1 passed the tmpfiles ownership test, then the collector sandbox runtime test returned `rc=1` with empty stdout/stderr. Therefore0.6.1 received no approval credit.

Independent inspection found a qualification-harness defect: the0.6.1 monolithic Python probe deliberately invoked `fork()` even though the service policy denies `fork` via `SystemCallFilter`, while the same process was also expected to survive and print every accumulated result. systemd/seccomp may terminate the service process for a filtered syscall rather than return an `OSError`. An expected fatal denial could therefore kill the reporter before it emitted any diagnostic, matching the owner-observed blank-output failure.

0.6.1a preserves the exact0.6.1 packaged `rescue-collector.service` bytes. The hotfix changes only runtime-probe qualification semantics plus version/docs/release bookkeeping.

## Corrected runtime-test contract

- Base live-systemd probe remains alive and must prove host `/etc` mutation, `/root` mutation, kernel-tunable mutation and AF_INET socket creation are denied.
- The base probe must also prove AF_UNIX and AF_NETLINK work, `/etc/shadow` remains readable, and CapBnd/CapPrm/CapEff equal exactly `CAP_DAC_READ_SEARCH + CAP_NET_ADMIN + CAP_SYS_PTRACE`.
- `fork()` is moved to its own transient unit. It prints `FORK_PROBE_ARMED` before the protected call.
- The harness accepts either an explicit EPERM/EACCES fork denial or nonzero transient-unit termination **only after** the armed marker proves the service reached the forbidden syscall.
- Successful fork, unexpected errno, or termination before the armed marker is a failure.
- `--self-test` deterministically exercises fatal-denial, errno-denial and invalid classifier fixtures without requiring systemd PID1.
- The ordinary static sandbox gate runs this classifier self-test.

## Unchanged security/product boundary

The exact0.6.1 collector service policy is byte-identical in0.6.1a: same three-capability bounding set, read-only system/home policy, kernel/control protections, private devices, namespace/SUID/realtime restrictions, AF_UNIX+AF_NETLINK only, and the same process/ptrace/mount/module/reboot/swap/clock/raw-I/O/BPF/perf/kexec syscall denials.

Collector protocol remains13; SnapshotResponse schema remains9; process/network event versions and all persistent archive/Evidence/Proof/baseline formats remain unchanged. No collector read class, research relation, RIVET/TETHER feature, enforcement/remediation path, BPF/LSM program, sensor, key, shell/external process, raw memory, or collector fork/exec path is added.

## Credited validation

Completed on the unchanged0.6.1a source unless stated otherwise:

- exact0.6.1 service-policy byte parity: PASS;
- Python syntax for corrected runtime probe: PASS;
- corrected fork-denial classifier `--self-test`: PASS;
- collector sandbox static policy contract: PASS;
- rendered service/socket `systemd-analyze verify`: PASS;
- package contract prior to freeze: PASS;
- privileged-boundary audit: PASS;
- clean fatal-warning fallback app+collector build with external reviewer-only ncurses compatibility header and installed versioned ncurses/tinfo libraries: PASS;
- full C++ matrix: **39/39 PASS**;
- release stability/version coherence at0.6.1a: PASS;
- staged install/upgrade/uninstall coherence and config preservation: PASS;
- Doctor integration through collector protocol13/snapshot9: PASS;
- real collector protocol integration: PASS;
- root tmpfiles ownership/repair regression: PASS;
- release-readiness integration: PASS;
- historical exact approved0.6 field archive replay under0.6.1a: PASS — 2,905 observations, sequence1-2905 contiguous,2 segments, hashes/gzip/manifest/private modes valid;
- historical exact approved0.6 Evidence-index replay under0.6.1a: PASS — 2,903 records,0 omissions, report binding VERIFIED, unsigned/internally-valid semantics preserved.

## Explicitly uncredited/corrected attempts

1. Exact frozen0.6.1 owner-native `check-root` sandbox probe failure (`rc=1`, blank stdout/stderr) receives **no sandbox PASS credit** and is the trigger for this hotfix.
2. The first0.6.1a release-readiness invocation in the reviewer container attempted an app rebuild without native ncurses development headers and failed at `#include <ncurses.h>`. No readiness/build credit from that invocation. The unchanged source was later built using the documented external validation-only ncurses shim, after which release-readiness passed.
3. The first clean0.6.1a full build/test invocation hit the runner ceiling mid-compile. No full-build or39/39 credit from that invocation. The same unchanged build tree was continued and completed39/39.
4. Reviewer-side `make check-root` has tmpfiles PASS but live sandbox **SKIP** because this container is not booted with systemd as PID1. A SKIP is never converted into live-enforcement PASS.

## Reviewer-environment limitation and mandatory owner gate

This reviewer container cannot execute the decisive transient-service sandbox semantics because systemd is not PID1. Therefore0.6.1a still has **no reviewer-side live systemd sandbox-enforcement PASS**.

Before approval, the owner must use the exact frozen0.6.1a candidate on the native Ubuntu/systemd host and run:

```text
sudo make check-root
```

Approval-grade output must show all of:

```text
Runtime directory tmpfiles regression passed.
Collector sandbox base negative/positive probe passed.
Collector sandbox fork denial passed (...).
Live systemd sandbox enforcement passed (...).
```

A SKIP is not sufficient. After that, install normally, run Doctor, and run a fresh watch/report to confirm the unchanged hardened service preserves expected procfs/maps, persistence/package/home, CN_PROC, conntrack/netlink/socket and other observer coverage without new unexplained degradation.
