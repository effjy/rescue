# Beta2 tiered retention and field hardening

## Field input

The first real Beta1 overnight watch ran for 4 hours, 19 minutes, and 45 seconds without a collector restart, reconnect, request failure, response failure, network-event loss, watcher queue overflow, or unresolved process-reconciliation issue.

It also exposed five practical limitations:

1. a roughly 91 MiB HTML report was difficult to open;
2. the 50,000-entry live/evidence bounds removed roughly the first 40 minutes of raw history;
3. process-event telemetry reported 86,105 cumulative dropped events without identifying the source;
4. persistence watcher health reported 156 add failures without paths or errno;
5. transient systemd-private directories and ephemeral UDP sockets produced repetitive MEDIUM noise.

Beta2 is intentionally driven by those observations.

## Retention design

### Goals

- Preserve complete session activity without unbounded memory.
- Keep normal HTML reports small and responsive.
- Preserve important findings even when routine INFO traffic is heavy.
- Permit targeted investigation without opening or parsing one enormous document.
- Bound disk use and report archive failure visibly.
- Keep authenticated evidence semantics separate and explicit.

### Data tiers

| Tier | Purpose | Bound |
|---|---|---|
| Live observation ring | terminal and recent context | configured entry count |
| Priority observation ring | compact security-relevant report history | configured row count |
| Gzip archive segments | complete raw session history | configured compressed-byte cap |
| Evidence chain | integrity/authenticity workflow | existing evidence retention/rotation policy |

### Segment format

Each session directory contains:

```text
rescue-session-YYYYMMDD-HHMMSS-PID/
├── session.json
├── events-000000.jsonl.gz
├── events-000001.jsonl.gz
└── ...
```

Each segment starts with a schema-v1 archive header followed by one observation-schema-v1 JSON object per line. Closed segments have SHA-256 hashes in the manifest.

The manifest is atomically rewritten and records:

- Rescue version and host;
- session start/finalization time and state;
- record, segment, rotation, and failure counts;
- configured limits and compression;
- per-segment sequence range, record count, sizes, timestamps, SHA-256, and current/closed state.

The session directory is mode `0700`. The manifest and segments are mode `0600`.

### Rotation and failure behavior

A segment rotates before appending a record that would exceed the configured uncompressed size, or when the elapsed segment interval is reached. Gzip is flushed after a configured number of records.

The compressed maximum is a safety cap. Because gzip output size changes at flush/close boundaries, the cap may be exceeded by the current bounded write/flush interval rather than being an exact quota. On limit or write failure:

- archive health becomes stopped;
- a visible HIGH archive finding is generated;
- the bounded monitor continues;
- the manifest records the error and completed segments.

## Compact report selection

The report merges observations by sequence from:

1. the bounded priority history; and
2. up to `reports.recent_observation_rows` recent live entries not already selected.

The report always includes active findings and retained incident cases separately from that timeline. The persistence inventory table is limited by `reports.persistence_rows` with an explicit truncation note.

This design keeps the report useful without pretending it is the raw event database.

## Streaming query

`rescue archive query` reads segments in lexical/index order, validates headers and observation JSON, and emits matching JSONL incrementally.

Supported filters:

- severity list;
- observation type;
- source;
- PID;
- minimum/maximum sequence;
- output limit;
- output file.

`rescue archive inspect` prints the session manifest. Closed-segment SHA-256 values are recorded there for independent verification.

## Process-event continuity

Beta1’s one cumulative `dropped` value could not identify the responsible layer. Beta2 reports:

- `kernel_sequence_gaps` — forward gaps in the Linux connector’s per-CPU sequence stream;
- `socket_drops` — receive-side `ENOBUFS` events;
- `ring_evictions` — cumulative bounded-ring turnover; Beta2a clarifies that this is not loss unless a client cursor actually falls behind;
- `netlink_overruns` — explicit netlink overrun messages;
- `receive_buffer_bytes` — effective socket receive buffer.

The collector requests a larger receive buffer, uses a larger event ring, and the client polls more frequently with larger batches. Cumulative loss remains visible, but the active finding resolves after the counters remain stable for `process_event_loss_resolve_seconds`.

## Watcher diagnostics

Inotify watch-add failures are aggregated by path in a bounded diagnostic set. Reports now answer which path failed, why, how often, and when it last failed.

## Noise classification corrections

### Temporary directories

Directory execute bits mean path traversal/search permission; they do not make a directory an executable payload. Temporary-path MEDIUM severity now requires an existing regular file with executable bits.

### UDP sockets

An unconnected UDP socket is not automatically a persistent service listener. Beta2 reserves the normal listener-open finding for TCP `LISTEN`; UDP remains observable and may still participate in other evidence-based rules.

## Security boundary

The archive is private operational history but is not automatically signed evidence. It can be deleted or modified by an actor with access to the owner account. Use the evidence signing/rotation workflow when authenticity and tamper detection are required.

The collector remains shell-free, read-only, bounded, and unaware of archive/evidence private keys.
