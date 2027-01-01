# Validation record — Rescue 0.3-alpha3a

## Scope

Focused detach-input-boundary hardening from the exact owner-approved Alpha3 source.
No collector protocol/schema, sensor, privilege, finding, scoring, archive/evidence,
investigation, or remediation change.

## Field basis and root-cause review

- Owner Watch 16 contained a valid detach followed by repeated detach/report/clear
  actions after its attachment client exited; the full archive and evidence remained
  intact.
- Controlled Watch 20 (`9d8a5d06a5e46934d609881cbca97ff42afefc63f73988b0bee8344a27ea2d40`)
  recorded exactly one detach, one deliberate post-resume report, no clear-history
  action, 325 contiguous archive observations, and a matching 323-record report
  evidence prefix. It did not reproduce the intermittent burst.
- Source review proved the boundary: one RWS1 client input packet is written whole to
  the PTY, while Alpha3 had no detached-state gate for unread bytes queued behind the
  first `d`.

## Fix and regression

- Detach is idempotent and immediately marks the unprivileged engine detached.
- Pending ncurses/terminal typeahead is flushed at detach.
- While detached, every input is ignored except the broker's existing private Ctrl-L
  fresh-attachment marker.
- The fresh marker flushes stale typeahead, re-enables input, and performs the approved
  complete resumed-terminal redraw.
- The persistent-watch integration queues `dRccddR` plus Up/Down escape sequences in
  one terminal write, then resumes, deliberately requests one report, and finalizes.
  It requires exactly one detach, zero clear-history actions, and one operator report
  request.

## Build and unit results

- Strict fatal-warning GCC C++17 build: passed.
- Strict fatal-warning Clang 17 C++17 build: passed.
- All 21 unit suites under GCC: passed.
- All 21 unit suites under Clang: passed.
- All 21 unit suites under ASan, LeakSanitizer, and UBSan: passed with halt-on-error.

The validation runner lacks ncurses development headers/linker metadata. As with prior
releases, compilation used an external minimal compatibility declaration and installed
versioned ncurses/tinfo runtime libraries. That compatibility material is outside the
source tree and must not be packaged.

## Normal integration results

Passed independently under GCC and Clang:

- pseudo-terminal controls, dashboard investigation, report/archive, signed baseline;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol v10 / snapshot v8;
- fragmented collector response across 20 packets;
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- persistent detach/list/exact-ID resume and hostile same-packet input regression;
- live anonymous W+X, executable `memfd`, and deleted-file fixture;
- live current/exact-identity/active-watch investigation;
- bounded unattended soak;
- privileged-boundary audit.

A grouped normal GCC tail reached its outer deadline after memory and investigation had
passed while soak was still running. It was not credited; only the isolated fixture was
removed, and soak/audit passed independently. A grouped Clang command similarly reached
its deadline before watch-resume completed; that constituent and the remaining tail
passed independently.

## Sanitizer results

The initial combined sanitizer compilation reached the runner ceiling without a
compiler or sanitizer diagnostic. The same partial build was continued to completion.
A grouped sanitizer integration command reached its outer deadline before watch-resume
completed; it was not credited and watch-resume passed independently.

Passed under ASan, LeakSanitizer, and UBSan:

- all 21 unit suites;
- terminal/report/archive;
- evidence rotation;
- baseline review/update;
- collector and fragmented transport;
- Doctor;
- collector restart;
- persistent resume plus hostile queued-input regression;
- executable-memory fixture;
- investigation integration;
- bounded soak.

No sanitizer diagnostic was observed.

## Security, installation, and compatibility gates

- Privileged-boundary audit passed: collector code contains no shell or external-process
  execution.
- Package contract passed.
- Staged installation, existing-config preservation, and staged Doctor passed.
- Normal Alpha3a binary verified the approved RC1 archive: 17 segments, 95,206
  observations, contiguous sequences 1–95,206, 4,409,311 compressed bytes, and
  54,278,387 uncompressed bytes.
- RWS1 transport v1 and watch descriptor v1 are unchanged.
- Collector protocol v10, snapshot v8, process-event v4, network-event v3, archive v1,
  baseline v2, observation v1, and evidence v3 are unchanged.

## Package-freeze requirement

The source tree must now be cleaned, internally rehashed, packaged deterministically,
and compared ZIP/tar path/hash/mode-for-mode. The exact final ZIP must repeat its
internal manifest check, strict rebuild, all 21 unit suites, the complete normal
integration matrix, package/staged-install/security gates, and approved RC1 archive
verification. Those post-freeze results and immutable package checksums are recorded in
the separate private recovery file and delivery note because editing this in-archive
record afterward would change the tested archive.
