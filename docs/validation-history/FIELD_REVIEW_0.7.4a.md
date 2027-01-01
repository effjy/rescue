# Rescue 0.7.4a field review — owner-approved

Exact frozen Rescue 0.7.4a was field-qualified by the owner on 2026-08-20 and explicitly approved after independent replay found **no recurrence** of the failed 0.7.4 persistence-BNC freshness/report-order defect.

## Approval artifact

- `watch-0.7.4a.tar.gz`: 482,106 bytes; SHA-256 `5f0a3a03fe304f86b080f78a61bad1d4a202600fa4bfbbf1ac5f789a63c62881`.
- Archive verifier PASS: 1,670 contiguous observations, 2 segments, 1 rotation, 0 write failures.
- Evidence verifier PASS: 1,668 records, 0 omissions, report binding VERIFIED.
- K and F Active Coverage Challenges PASS.
- Process-event and network-event total loss remained zero.

## Decisive hotfix proof

The final Persistence Surface Coverage checkpoint and the final persistence Bounded Negative Claim evaluation used the same endpoint timestamp `1787282376636`. The persistence BNC carried `inventory_complete=true` and `watcher_complete=false`, matching the current coverage ledger rather than stale/default state. F success did not launder incomplete watcher coverage; the bounded negative claim correctly remained `suspended`.

## Adjacent observer health

- collector protocol13; restarts/reconnects0/0;
- executable-memory inventory 307/307 processes, 8,189/8,189 mappings, 0 unreadable/truncated; memory provenance 10/10 coherent;
- Stable Socket Object Continuity 20/20 bound; Process/Socket Ownership 20/20 coherent;
- Persistence Transition Coherence 290 declarations /24 runtime coherent /0 positive seams /0 indeterminate;
- RIVET final snapshot 425 meters, 359 observed/66 unsupported, principal sets65/65 exact; latest stable-scope membership binding remained fail-closed under churn;
- package verification 94 verified /0 mismatch /0 missing-unreadable.

The field bundle does not preserve raw Doctor/Pong snapshot-schema output, so it is not used as a fresh independent Doctor13/13 proof. Exact-candidate reviewer qualification had already established Doctor protocol13/snapshot13.

## Promotion

No Rescue 0.7.4a release defect was identified. Exact frozen 0.7.4a bytes were promoted unchanged to OWNER-APPROVED/canonical/immutable and became the sole approved development parent. Failed exact 0.7.4 remains frozen unapproved historical evidence and is never a parent.
