# Rescue 0.3-alpha4 — Rotating Evidence Checkpoints

## Field trigger

Owner Watch 22 ran for 10:19:19 and preserved 145,873 contiguous observations in the
full-session archive. Its HTML report evidence sidecar remained internally valid but
reached the existing 50,000-record bound, retaining only sequences 95,850–145,849 and
explicitly omitting 95,849 earlier observations. No archive data was lost; the field run
showed that a long report needed bounded segmentation rather than one bounded window.

## Design

When an operator requests an HTML report, the unprivileged watch engine:

1. records the report request as an observation;
2. seals the currently open gzip archive segment at that exact checkpoint boundary;
3. atomically writes the HTML report;
4. replays every sealed canonical archive segment in sequence order;
5. writes bounded Evidence v3 files containing at most 50,000 records each; and
6. writes one evidence-index v1 file binding segment membership, hashes, sequence
   coverage, cross-segment checkpoints, collector identity, and the exact report hash.

A typical bundle is:

```text
rescue-report-TIMESTAMP.html
rescue-report-TIMESTAMP.html.evidence.index.json
rescue-report-TIMESTAMP.html.evidence.000000.jsonl
rescue-report-TIMESTAMP.html.evidence.000001.jsonl
rescue-report-TIMESTAMP.html.evidence.000002.jsonl
```

The archive continues after a report by opening a fresh segment on the next observation.
A later report replays the now-larger archive into its own independent bundle; it does
not mutate an earlier report or evidence bundle.

## Chain and index semantics

Each evidence segment is an unchanged Evidence v3 bundle. Segment N begins from segment
N-1's final record hash and previous checkpoint hash. The index records:

- exact canonical numbered filenames and SHA-256 values;
- first/last observation sequence and record count per segment;
- chain anchor, final record hash, previous checkpoint, and checkpoint hash;
- exact total records, first/last sequence, and omitted-record count;
- report path and SHA-256;
- collector session identity/start/restart count;
- one canonical index payload SHA-256; and
- optional Ed25519 index signature and signer key ID.

The default bundle is unsigned and is reported only as
`UNSIGNED/INTERNALLY VALID INDEX`. With an evidence private key, every segment and the
index are Ed25519-signed and verification reports `SIGNED/VALID INDEX`.

## Verification

```bash
rescue evidence verify-index REPORT.evidence.index.json
rescue evidence verify-index REPORT.evidence.index.json --report MOVED_REPORT.html
rescue evidence verify-index REPORT.evidence.index.json --no-report-check
rescue evidence verify-index REPORT.evidence.index.json --key PUBLIC_KEY.pem
```

Verification rejects:

- missing, extra, duplicate, noncanonical, or reordered numbered segments;
- symlinks, non-regular files, or non-private modes;
- altered segment bytes or index metadata;
- sequence gaps, overlaps, duplicates, or total mismatches;
- broken cross-segment hash/checkpoint continuity;
- segment/index collector or report metadata disagreement;
- report SHA-256 mismatch;
- unsupported or malformed index signatures;
- a supplied public key for an unsigned index; and
- a signed index without the required public key.

`--no-report-check` verifies evidence integrity without asserting that a report file is
present. It does not authenticate unsigned evidence.

## Bounds and failure behavior

- Default report evidence segment bound: 50,000 records.
- Index parser bound: 64 MiB.
- Maximum accepted index segment count: 100,000.
- Archive replay accepts only private regular non-symlink canonical segment files.
- Evidence writing is local, read-only with respect to monitored state, and performed by
  the unprivileged engine.
- The index is written last. A failed replay/index write creates a HIGH evidence failure
  observation and never claims a complete bundle.
- If the full-session archive is disabled or unavailable, Rescue preserves the previous
  bounded single-sidecar fallback and labels it explicitly.

## Compatibility

Collector protocol v10 (`RSCA`), snapshot v8, process-event v4, network-event v3,
archive v1, baseline v2, observation v1, Evidence v3, watch descriptor v1, and RWS1
transport v1 are unchanged. Alpha4 adds evidence-index schema v1; it does not replace or
renumber Evidence v3. Existing Evidence v1/v2/v3 verification and periodic signed
Evidence v3 rotation remain supported.

No collector code, privilege, sensor, finding, score, correlation rule, remediation,
raw-memory access, eBPF, remote forwarding, or private-key handling in the collector is
added.
