# Rescue 0.3-alpha1b validation record

## Scope

Focused field hotfix from the exact delivered `0.3-alpha1a` candidate. The persistent
watch feature remains unchanged except for interruption-safe collector transport and a
full ncurses terminal reinitialization/redraw on attachment. No sensor, privilege,
protocol, schema, finding, scoring, archive, evidence, or loss semantic changes.

## Owner-reported defect

After detaching with `d` and resuming the same session, the owner observed:

```text
Privileged collector unavailable: collector receive failed: Interrupted system call
Collector unavailable; using direct in-process fallback: collector receive failed: Interrupted system call
```

The collector recovered a second later, proving the interruption was transient rather
than an actual collector outage. The owner also reported visual glitches after resume.

## Root cause and fix

- PTY resize on attachment can deliver `SIGWINCH` while the watch engine is blocked in
  collector `recvmsg(2)`.
- Collector packet send/receive now retry `EINTR` and preserve the in-flight frame.
- The broker no longer sends a redundant explicit `SIGWINCH` after `TIOCSWINSZ`.
- A newly attached terminal receives a broker-triggered Ctrl-L request; the engine
  re-enters ncurses program mode, restores alternate-screen initialization, and forces
  a complete redraw.
- Watch UUID, collector UUID, cursors, archive sequence, findings/incidents, evidence,
  and correlation state are preserved.

## Build and unit validation

PASS under fortified fatal-warning GCC:

- both binaries build with `-Werror` and `_FORTIFY_SOURCE=2`;
- both report `Rescue 0.3-alpha1b`;
- all 19 unit suites pass;
- collector protocol unit coverage deliberately interrupts a blocking receive with
  `SIGUSR1` and receives the response frame intact.

The validation runner lacks the normal ncurses development package. A temporary
external compatibility declaration and runtime-library symlink were used only outside
the source tree and are excluded from release archives.

## Integration validation

PASS:

- pseudo-terminal controls, HTML report, archive inspect/query/verify, signed baseline;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol and 19-packet fragmented transport;
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach, bare list, exact-ID resume, report, stop/finalize, finalized-session
  rejection, and terminal-client-loss recovery;
- resumed output includes a fresh alternate-screen entry and complete screen clear;
- socket-backed collector resume with repeated terminal resizes creates no
  `Interrupted system call`, no false collector-unavailable finding, and no direct
  fallback;
- bounded soak;
- privileged-boundary audit.

A grouped integration invocation reached the runner command ceiling after collector
restart had passed. The unfinished resume, soak, audit, package, and install gates were
run separately. The timeout itself is not recorded as a pass or failure.

## Sanitizer validation

The combined sanitizer compilation reached the runner command ceiling twice without a
compiler or sanitizer diagnostic. The same partial build was continued. The changed
paths then passed with ASan/LeakSanitizer/UBSan halt-on-error enabled:

- collector protocol, including deterministic interrupted receive;
- persistent watch-session unit suite;
- socket-backed detach/resume/repeated-resize/full-redraw integration.

Alpha1a's unchanged broader code base had already completed all 19 sanitizer unit suites
and integration constituents. Alpha1b does not claim that its timed-out aggregate
sanitizer command completed.

## Packaging and exact-archive validation

Package contract, privileged-boundary audit, and staged installation/configuration
preservation passed before freezing.

The deterministic ZIP and tar.gz contain identical 155-entry trees. The source tree has
140 files; internal `SHA256SUMS` covers 139 files and excludes itself. `RESTORE.md`,
binaries, build output, reports, runtime descriptors/sockets, sessions, keys, and the
external ncurses compatibility material are absent.

The exact delivered ZIP was extracted into a fresh directory and passed:

- internal `SHA256SUMS` verification;
- clean fortified fatal-warning GCC rebuild of both binaries;
- all 19 unit suites;
- socket-backed detach/list/exact-resume/repeated-resize/full-redraw/report/finalize
  integration;
- package contract;
- staged installation and configuration preservation;
- backward verification of the approved finalized RC1 field archive: 95,206 contiguous
  observations across 17 segments, with all hashes, gzip streams, metadata, private
  modes, counts, and boundaries valid.

## Qualification status

Candidate remains unapproved until owner build/install and detach/resume qualification.
Canonical parent remains owner-approved Rescue 0.2. `0.3-alpha1` and `0.3-alpha1a` are
superseded and immutable as delivered.
