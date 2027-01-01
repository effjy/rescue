# Rescue 0.3-alpha1 validation record

Date: 2026-08-03  
Canonical parent: exact owner-approved Rescue 0.2 source archive  
Candidate scope: persistent watch sessions and reattachable UI

## Scope integrity

Alpha1 adds an unprivileged persistent watch broker, PTY-hosted watch engine, private local attachment transport, bare active-session listing, exact-ID resume, detach/stop lifecycle, and Doctor/report visibility. It does not change collector protocol v9, snapshot v7, process v4, network v3, archive v1, baseline v2, observation v1, evidence v3, loss semantics, package classification, scoring, or the privileged collector boundary.

## Build and static gates

- GCC fatal-warning C++17 build: PASS.
- Clang 17 fatal-warning C++17 build: PASS.
- Privileged-boundary audit: PASS; collector contains no shell or external-process execution path.
- Temporary ncurses compatibility declarations were external to the source tree and are excluded from packaging. An initial Clang run exposed signedness differences in that external declaration plus one genuine source signedness warning in JSON escaping. The source warning was fixed; the external declaration was corrected; the clean Clang build then passed with `-Werror`.

## Unit suites

All 19 suites passed under GCC, Clang, and ASan/LeakSanitizer/UBSan:

1. parsers;
2. observations;
3. configuration;
4. options;
5. baselines;
6. collector protocol;
7. process events;
8. process reconciliation;
9. network attribution;
10. persistence;
11. network events/conntrack;
12. evidence;
13. correlation;
14. correlation replay;
15. baseline diff;
16. recursive inotify;
17. package integrity/scoring;
18. observation archive rotation/verification;
19. persistent watch sessions.

## Persistent-watch acceptance

PASS:

- normal start creates a private persistent watch;
- `d` detaches without stopping the engine;
- `rescue --resume` lists the UUID, start/duration, state, record count, and archive path;
- `rescue --resume SESSION_ID` attaches to the exact watch;
- runtime directory is `0700`; descriptor/socket are `0600`;
- descriptor records Alpha1 version, broker/engine PIDs, archive path, and attached state;
- Doctor reports the detached active watch;
- filesystem activity performed while detached is retained;
- report binds the persistent watch UUID and detachable/resumable lifecycle;
- `R` reports without stopping;
- `q` plus stop finalizes the existing archive;
- archive verification proves contiguous coverage;
- finalized sessions disappear from the active list and reject resume;
- killing only the terminal client leaves a detached watch that can be resumed and finalized.

## Integration gates

PASS under normal GCC, Clang, and sanitizer builds where applicable:

- pseudo-terminal controls, report generation, archive inspect/query/verify, signed baseline;
- persistent watch detach/list/resume/report/finalize;
- evidence rotation and chain verification;
- baseline diff/review/update;
- collector protocol;
- fragmented collector transport (approximately 918-921 KiB across 19 packets in observed runs);
- Doctor pass/warn/fail behavior;
- collector restart/session resynchronization;
- bounded unattended soak;
- staged installation/configuration preservation;
- package contract.

## Backward archive verification

The Alpha1 binary verified the approved RC1 field archive:

```text
Rescue version: 0.2-rc1
State: finalized
Segments: 17
Observations: 95206
Sequence coverage: 1-95206 (contiguous)
Compressed bytes: 4409311
Uncompressed bytes: 54278387
Segment hashes, gzip streams, manifest metadata, and private modes: valid
```

## Runner-ceiling record

Several aggregate commands reached the execution runner's command ceiling:

- normal `make check` reached the ceiling as the final persistent-watch integration began after every earlier constituent passed;
- sanitizer compilation reached the ceiling and was continued using the same build;
- one sanitizer integration group reached the ceiling between completed constituents.

These aggregate invocations are recorded as timeouts, not passes or failures. Every remaining constituent was run separately and passed without compiler or sanitizer diagnostics.

## Packaging and exact-archive validation

The delivered ZIP and tar.gz are generated deterministically from a clean source tree, contain matching paths and per-file hashes, include an internal `SHA256SUMS`, exclude `RESTORE.md`, build output, runtime sockets/descriptors, reports, archives, keys, and external compatibility material, and are validated after extraction. Exact delivered-ZIP results and final external hashes are recorded in the delivery checksum file and private recovery handoff.

## Qualification status

Implementation and local/exact-archive validation complete. Candidate awaits owner installation, detach/resume field watch, report/finalization verification, and explicit approval. Only owner approval can make Alpha1 canonical.
