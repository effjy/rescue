# Rescue 0.3-alpha3 — Investigation Drill-Down

## Purpose

Rescue already records process, executable-memory, network, persistence, finding, incident, archive, and evidence context. Alpha3 turns that existing telemetry into a bounded read-only dossier for one exact process identity.

The feature answers a narrow question:

> What does Rescue currently know about PID `P` with `/proc` start-time ticks `T`, and which retained watch records support that view?

It is not a new sensor and it does not claim to determine whether a process is benign or malicious.

## Interfaces

Live command:

```bash
rescue investigate --pid PID
```

Exact identity and active-watch history:

```bash
rescue investigate --pid PID --start-time TICKS --session SESSION_ID
```

The active dashboard adds:

```text
i                 open/cycle process investigation
Right/Down        next candidate
Left/Up           previous candidate
Esc               close investigation
```

Candidates are prioritized from exact-context active findings, active incidents, recent exact-identity observations, and then the current process inventory.

## Dossier contents

The command and dashboard can show, within explicit limits:

- PID plus `/proc/<pid>/stat` start-time ticks;
- current name, executable, command line, UID, parent, tracer, cgroup, and network namespace;
- nearest-parent-first ancestry from the same process snapshot;
- existing package-integrity-map coverage for the executable path, when present;
- executable mappings, prioritizing deleted file-backed and unexplained W+X rows;
- expected-JIT, unexplained-W+X, and deleted mapping totals;
- current sockets joined only when the exact identity still owns the PID in the same snapshot;
- active findings whose preserved context contains the same PID/start-time identity;
- incidents whose encoded identity or evidence sequence proves the same process identity;
- bounded observations carrying the same PID/start-time identity;
- active watch UUID, archive directory, and observation/archive sequence references.

Incident evidence sequence numbers are shown when the existing correlation engine recorded them. An observation sequence is an archive reference and can also be an evidence reference when retained by the report/evidence chain; Alpha3 does not imply that every archive record is signed evidence.

## Exact identity and PID reuse

PID alone is not a process identity. Alpha3 requires PID plus start-time ticks for historical attribution.

- `--start-time` rejects a currently reused PID.
- memory mappings already carry PID plus start-time ticks.
- findings require preserved exact identity context.
- observations without matching start-time ticks are omitted and counted.
- current socket owners carry PID but no independent start time, so they are joined only when the same collector snapshot confirms the requested identity is still current.
- PID-only incidents are omitted unless retained evidence sequences connect them to exact-identity observations; incident IDs that already encode start-time ticks may be accepted directly.

Rescue prefers an explicit omission over attributing old activity to a new process that reused the same PID.

## Active-watch history replay

`investigate` may discover the sole active watch or select one by exact/unambiguous session prefix. It reads only canonical `events-NNNNNN.jsonl.gz` regular files from the private active archive.

Replay is bounded by:

- 4,096 archive segments;
- 250,000 parsed archive observations;
- 2 MiB per encoded observation line;
- 8,192 correlation-history observations;
- 10,000 replayed finding states;
- 256 retained identity-bound observations by default, configurable from 1 to 4,096.

Symlinked or noncanonical segment entries are ignored. An actively written gzip tail may be incomplete; in that case Rescue reports that only complete flushed records were available. A live investigation does not finalize, repair, modify, or authenticate the watch archive.

## Trust and privilege boundary

The CLI and dashboard are unprivileged and read-only. They reuse the existing collector snapshot and active-watch archive. Alpha3 adds no collector field, protocol version, capability, shell execution, external process, private key, raw-memory read, `ptrace`, eBPF program, or remediation action.

Package text means “coverage in Rescue's existing package-integrity map,” not a new complete executable-to-package ownership query. Same-user malware, root compromise, kernel compromise, process races, configured bounds, and unreadable `/proc` state can still limit or falsify visibility.

## Compatibility

Alpha3 preserves:

- collector protocol v10 (`RSCA`);
- snapshot schema v8;
- process-event v4;
- network-event v3;
- archive v1;
- watch descriptor and RWS1 attachment v1;
- baseline v2;
- observation v1;
- evidence v3, with documented older verification support.

## Deliberately deferred

- investigation of finalized archives without a live process snapshot;
- raw process-memory or code-byte inspection;
- YARA or signature scanning;
- namespace entry or container-runtime introspection;
- remediation, suspension, kill, or quarantine;
- eBPF event collection;
- remote investigation or fleet support.
