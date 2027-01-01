# Rescue 0.3-alpha9 — Integrity Hardening

Alpha9 is a bounded hardening release built only from the exact owner-approved
`0.3-alpha8` source archive after the owner supplied `HARDEN.md` audit findings.
It changes verification, identity handling, and archive-query safety without changing
collector protocol v11 or any persistent on-disk schema.

## 1. Evidence checkpoint must terminate the file

Standalone Evidence v1/v2/v3 verification now requires exactly one checkpoint and true
end-of-file immediately after that checkpoint line. A record, second checkpoint, blank line,
or arbitrary bytes after the checkpoint is rejected. Bundle-chain and evidence-index segment
verification inherit the same rule.

## 2. Outer evidence sequence must match the hash-chained observation

Every evidence record's embedded observation is parsed with the existing observation-v1 parser.
The outer record `sequence` must equal the embedded observation `sequence`. This authenticates
existing sequence display/attribution semantics without changing Evidence v3 because the embedded
observation is already inside the record-hash domain.

## 3. Bounded evidence verification

File-based evidence verification is fail-closed and bounded:

- regular files only, opened with `O_NOFOLLOW`;
- maximum file size: 512 MiB;
- maximum encoded line: 2 MiB;
- maximum records per verified standalone segment: 250,000;
- growth/size change while reading is rejected; and
- FIFO/device/non-regular inputs are rejected before streaming.

Evidence-index verification checks index size before allocation and evidence-segment size before
hashing, then invokes the same bounded segment verifier.

## 4. Exact-identity suspicious-path state across re-exec

Suspicious executable-path findings are keyed by PID plus process start-time identity. Every exec
replaces that identity's path state: a suspicious path activates the finding; a safe path resolves
it immediately. Stale path findings from a previous identity using the same PID are retired.
Network correlation requires matching PID plus start time and never falls back to a PID-only path
finding.

## 5. Archive query validates segment headers and sequence continuity

`rescue archive query` no longer discards the first gzip line blindly. It requires canonical
`events-NNNNNN.jsonl.gz` names and contiguous indexes, parses every segment header, and requires
consistent format/schema/host/rescue-version/session-start metadata. Header first-sequence values
and every observation sequence must form one contiguous readable prefix across segments.

The output limit limits emitted matches, not validation: the query continues validating the
remaining readable archive even after enough matching rows have been selected.

## 6. Atomic private query export

`archive query --output` now creates its destination once using
`O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, enforces mode `0600` on the open descriptor,
writes via that descriptor, checks `fsync` and `close`, and removes its own partial output when a
query fails. Existing paths and symlinks are never followed or truncated.

## Compatibility

Unchanged:

- collector protocol v11 (`RSCA`);
- collector snapshot v8;
- process-event v4 and network-event v3;
- observation archive v1;
- baseline v2;
- observation v1;
- Evidence v3 and evidence-index v1;
- watch descriptor v1; and
- RWS1 v1.

Previously valid canonical artifacts remain valid. Inputs that relied on unauthenticated trailing
bytes, mismatched outer/inner evidence sequence metadata, malformed archive headers, sequence
discontinuities, or unsafe query-output creation are intentionally rejected.
