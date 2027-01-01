# Rescue 0.3-alpha6 — Finalized Investigation

## Purpose

Alpha6 extends Rescue's existing Investigation Drill-Down to a finalized schema-v1
observation archive. It answers one bounded historical question:

> What exact-identity process context did Rescue preserve for PID `P` with
> `/proc/<pid>/stat` start-time ticks `T` in this finalized watch?

It does not reconstruct a live host, infer missing facts, authenticate an unsigned
archive, or claim that a process was benign or malicious.

## Interface

```bash
rescue investigate \
  --archive /path/to/rescue-session-ID \
  --pid PID \
  --start-time TICKS \
  --history-limit 256
```

`--archive` and `--session` are mutually exclusive. Finalized mode requires a positive
PID and start-time identity. It never contacts the collector or falls back to direct
collection.

## Verification and replay sequence

1. Run the existing finalized archive verifier.
2. Require private regular canonical archive members and finalized manifest state.
3. Enforce at most 4,096 segments and 250,000 records, with 2 MiB per JSONL line.
4. Enumerate the exact canonical `events-NNNNNN.jsonl.gz` membership.
5. Compute a byte-level fingerprint of `session.json` and all archive segments.
6. Replay every observation in exact contiguous sequence order.
7. Retain only bounded presentation state and correlation history.
8. Verify the archive again.
9. Recompute the byte-level fingerprint and reject any changed archive.

The second verifier pass protects the archive contract; the stable fingerprint also
ensures the bytes replayed did not change while the dossier was built.

## Exact identity

PID alone is never enough for historical attribution. An observation belongs to the
requested identity only when:

- its PID equals the requested PID; and
- its `start_time_ticks` attribute is valid and equals the requested value.

Same-PID observations with absent or mismatched start time are omitted and counted.
Incident inclusion still requires an identity-encoded incident ID or an evidence
sequence that intersects the complete exact-identity sequence set. That proof set is
maintained independently of the smaller displayed observation window.

## Reconstructed dossier

Within explicit bounds, finalized mode may show:

- last preserved process name, executable, command line, UID, parent PID, tracer PID,
  cgroup, and network namespace;
- representative executable-mapping contexts that were actually archived;
- representative socket/network contexts that were actually archived;
- active finding state as of the archive's final observation;
- deterministically replayed incidents whose identity is proven;
- a bounded recent exact-identity observation window;
- exact archive sequence range, segment count, record count, version, host, and path;
- explicit omission, malformed-context, and replay-bound notes.

Mapping and socket rows are historical observation contexts, not a synthesized final
snapshot. Parent ancestry is omitted unless an exact parent identity is available; Alpha6
does not infer parent start time from a PID alone.

## Bounds

Default replay bounds are:

- 4,096 archive segments;
- 250,000 archive records;
- 2 MiB per encoded observation line;
- 8,192 rolling correlation-history observations;
- 10,000 replayed finding states;
- 256 displayed identity observations by default, configurable from 1 to 4,096;
- inherited dossier limits of 32 ancestors, 128 mappings, 128 sockets, 64 findings,
  and 64 incidents.

A reached bound is reported. Rescue does not silently convert incomplete replay into a
complete historical claim.

## Trust language

A valid schema-v1 archive proves internal consistency, exact membership, hashes, gzip
integrity, private modes, record counts, and contiguous sequence coverage. It does not
prove who created the archive. Archive sequence numbers are not described as signed
evidence membership unless a separate evidence index establishes that relationship.

Same-user compromise before finalization, root or kernel compromise, missing telemetry,
configured bounds, disk loss, and unrecorded intermediate state remain outside the proof.

## Compatibility and privilege

Alpha6 adds no sensor, collector field, privileged operation, protocol version, snapshot
schema, archive schema, evidence schema, score, remediation path, raw-memory read,
`ptrace`, namespace entry, shell, or external process. The collector remains unchanged.

Compatibility remains collector protocol v10, snapshot v8, process v4, network v3,
archive v1, baseline v2, observation v1, Evidence v3, evidence-index v1, watch descriptor
v1, and RWS1 v1.
