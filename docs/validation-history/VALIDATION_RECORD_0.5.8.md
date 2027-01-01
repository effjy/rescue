# Rescue 0.5.8 Validation Record — Stable Socket Object Continuity v1

Status: FROZEN CANDIDATE; implementation/reviewer qualification, deterministic package qualification, and pre-delivery exact-byte replay complete; OWNER FIELD APPROVAL PENDING.

Parent: exact OWNER-APPROVED Rescue 0.5.7. Parent tar SHA-256 `1371f35509e1f597b78e0c16fe8bae1d8d9dc0cafd0c4a029ac2f27d49f3c87f` verified before extraction.

Scope is limited to one additive unprivileged/read-only Linux `NETLINK_SOCK_DIAG` kernel-cookie witness, `stable-socket-object-continuity-v1` schema1, neutral continuity transitions, checkpoint/report presentation, focused regressions, and release bookkeeping. Collector protocol remains v12; network-event schema remains v4. No collector privilege, shell/external-process, BPF, ptrace, namespace-switch, packet-payload, enforcement, or dependency expansion.

## Semantics under qualification

- Endpoint tuple continuity is never treated as continuity of the same kernel socket object.
- A relation is `bound` only when one current proc socket record joins exactly to one contemporaneous sock_diag record by protocol + inode + local endpoint + remote endpoint and the diagnostic record carries one usable nonzero kernel socket cookie.
- Missing/unsupported/incomplete/no-match diagnostic evidence => `unavailable`.
- Ambiguous exact joins or one cookie colliding across distinct current socket witnesses => `indeterminate`.
- Any unavailable/indeterminate/bounds keeps aggregate continuity coverage incomplete.
- Cookie scope: `current-network-namespace-observed-socket-lifetime`.
- Interpretation: `socket_object_identity_not_network_causality`; tuple boundary: `same_tuple_not_same_socket_object`.
- `tuple-rebound` and `object-tuple-changed` are neutral continuity facts, not suspicion, authorization, benignity, or causal attribution.
- First observation is quiet.

## Credited validation

- Exact approved parent tar hash verification: PASS.
- Strict GCC compile under project fatal-warning policy for `src/socket_object_continuity.cpp`, `src/app_scans.cpp`, and `src/reports/html_report.cpp`: PASS.
- Focused Process / Socket Ownership test, extended with object-continuity fixtures: PASS. Fixtures cover exact cookie binding; missing join unavailable; ambiguous join indeterminate; duplicate-cookie collision indeterminate; distinct cookies on one tuple retained independently; incomplete diagnostic dump fail-closed; tuple-rebound; object-tuple-changed.
- Release package contract: PASS with one current root validation record and 43 historical validation records.
- Privileged-boundary audit: PASS; no collector shell/external-process expansion.
- Full inherited C++ executable matrix: **38/38 PASS** using an external validation-only ncurses header shim plus host runtime libraries because this reviewer container lacks ncurses development headers. Shim is outside the source/package and gives no product dependency credit.
- Focused ASan+UBSan+leak check of Process / Socket Ownership + Stable Socket Object Continuity: PASS.
- Changed-surface FORTIFY compile (`socket_object_continuity.cpp`, `app_scans.cpp`, `html_report.cpp`): PASS.
- Main binary + collector build with external validation-only ncurses header shim: PASS.
- Pseudo-terminal/signed-baseline integration: PASS after adding current-report contract checks for `Stable Socket Object Continuity v1`, `stable-socket-object-continuity-v1`, `same_tuple_not_same_socket_object`, and `network_activity_causal_attribution=not_claimed`.
- Reviewer-kernel fail-closed runtime behavior is exercised by normal terminal integration without crash; modern positive cookie witness is not claimed in this environment.

## Explicitly uncredited/environment-limited attempts

- A direct strict `src/app.cpp` compile attempt without the validation shim failed because this container has no `<ncurses.h>`; a surrounding shell command incorrectly printed a later PASS marker because it lacked `set -e`. This invocation is **not credited**.
- The first inherited `make test` attempt stopped for missing `<ncurses.h>` and receives **no matrix credit**.
- The first shim-assisted inherited matrix attempt stopped because the external shim omitted `flushinp`; it receives **no matrix credit**. The corrected external shim run is the credited 38/38 run above.
- A natural modern `SOCK_DIAG_BY_FAMILY` probe in this reviewer kernel returned kernel `ENOENT`; this is **not credited as a positive kernel-cookie test**. Independent validation-only interception showed the installed `ss` binary first attempts the same modern request and then falls back to the legacy TCP diagnostic interface here. RESCUE intentionally does not use that legacy fallback as a substitute object witness.

## Reviewer-environment qualification boundary

This container cannot positively demonstrate the modern kernel-cookie path because the kernel rejects the modern sock_diag request. The implementation therefore remains fail-closed here. The owner Ubuntu native field watch is the authoritative positive witness gate. Desired field checkpoint: backend available; 4/4 diagnostic queries succeed; nonzero object-bound relations for ordinary active TCP/UDP sockets; zero cookie collisions; coverage only incomplete for actual diagnostic/join/bounds failure. A harmless same-port close/recreate `tuple-rebound` is useful but optional.

## Package qualification / freeze

- Preliminary deterministic package qualification: ZIP A/B byte-identical; tar.gz A/B byte-identical; 291 regular files +17 directories =308 stored entries; internal manifest290/290; ZIP/tar path/type/mode/file-SHA parity exact; fresh preliminary ZIP package-check/audit PASS. Preliminary archive hashes are validation lineage only and are not candidate hashes.
- Source semantics froze before final bookkeeping promotion. Only this validation record and SAVEPOINT status wording changed after preliminary qualification.
- Final deterministic candidate pair must be rebuilt after this promotion and then replayed from the exact delivered bytes. Candidate remains not owner-approved until native Ubuntu field qualification and explicit owner approval.

## Pre-delivery exact-byte replay

- Post-bookkeeping deterministic ZIP A/B and tar.gz A/B were byte-identical; ZIP/tar stored-tree parity exact; exact ZIP internal manifest290/290 PASS; fresh exact ZIP package-check/audit PASS; focused exact ZIP socket ownership/object-continuity test PASS.
- The first combined exact-ZIP replay command reached the runner ceiling during the fresh main-binary build after the completed gates above. No blanket PASS was assigned to the interrupted portion. The interrupted terminal fixture left a live child/stale watch runtime entry; only that validation fixture was terminated/cleaned.
- The same exact extracted ZIP subsequently completed the main binary build. A first integration retry correctly refused to start while the stale fixture runtime entry still existed; after confirming no Rescue process remained and removing only that stale validation runtime entry, terminal/report integration PASS.
- Final release bookkeeping after this section is documentation-only; candidate archives must be rebuilt deterministically once more and receive a short exact-final integrity replay before handoff.

## Final documentation-only promotion

The immediately preceding exact archive completed deterministic/parity/manifest/package/audit/focused object-continuity verification; its fresh full main build reached the runner ceiling and was explicitly uncredited until the same extraction completed the build + terminal/report integration successfully. This final promotion changes only SAVEPOINT/validation wording, not source/test semantics. Final delivered archives are rebuilt deterministically once more and receive manifest/parity/package/audit/focused regression verification before handoff; main/report semantic qualification is inherited only because all source/test bytes are unchanged from the exact archive that completed that gate.
