# Process-event telemetry and reconciliation in Rescue 0.2

## Backend

The privileged collector receives Linux CN_PROC records over `NETLINK_CONNECTOR`. If subscription fails, the collector remains available for bounded snapshots and Rescue explicitly reports polling fallback.

## Task versus process identity

Linux exposes a task PID and a process TGID. Worker threads have distinct task PIDs but share their process TGID. Rescue stores both identifiers.

| Event | `task_pid == task_tgid` | `task_pid != task_tgid` |
|---|---|---|
| fork | add/update process identity | count thread lifecycle only |
| exit | remove process identity | count thread lifecycle only |
| exec/identity/comm | enrich process TGID | enrich TGID where available |

Only a process-leader exit removes a process.

## Stable process identity

Rescue identifies an observed process with:

```text
PID + /proc/<pid>/stat field 22 (start-time ticks)
```

Enrichment includes PID, parent, UID, tracer, start time, comm, executable, bounded command line, cgroup, and network namespace.

## Synchronized startup seed

Snapshot schema v7 carries the CN_PROC subscription boot time and event sequence watermark. Rescue seeds every `/proc` process as initial state and consumes later events after that watermark.

## Source-specific continuity

Beta2a separates:

- per-CPU connector sequence gaps;
- socket receive-buffer drops (`ENOBUFS`);
- exact client cursor loss when the requested sequence is older than the first retained event;
- collector ring evictions, which are capacity telemetry and not loss by themselves;
- netlink overrun messages.

The collector requests a 16 MiB receive buffer and reports its effective size. Its default ring is 65,536 records. The monitor defaults to a 100 ms poll and batches up to 2,048 events.

Collector loss, exact client cursor loss, and cumulative ring evictions remain separately visible in reports. The active MEDIUM continuity finding resolves after no counter changes for the configured interval, because a historical isolated gap is not the same as ongoing loss.

## Reconciliation severity

A difference between event state and `/proc` is telemetry evidence, not automatically a hidden-process verdict.

- Pre-subscription process restored from `/proc`: INFO.
- Stale event-only process absent from `/proc`: INFO and bounded pruning.
- Readable, attributable post-subscription snapshot-only process: LOW, then MEDIUM after repeated scans.
- PID reuse without matching retained lifecycle event: LOW, then MEDIUM.
- Persistent process with incomplete metadata under healthy privileged telemetry: MEDIUM, then HIGH.
- Event loss remains a separate collector finding.

## Configuration

```ini
[collector]
process_event_poll_ms = 100
process_event_max_batch = 2048
process_event_loss_resolve_seconds = 300
process_reconciliation_escalation_scans = 3
process_reconciliation_stale_scans = 2
process_reconciliation_max_details = 16
```

## Boundaries

CN_PROC can lose records, is not present in all environments, and is controlled by the running kernel. Snapshot reconciliation restores current state but cannot reconstruct lost historical executions or exits. Namespace visibility is bounded; Rescue does not enter arbitrary process namespaces.
