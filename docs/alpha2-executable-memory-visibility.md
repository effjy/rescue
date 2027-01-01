# Rescue 0.3-alpha2b — Executable Memory Visibility

## Problem

File integrity and process executable paths do not describe every instruction-bearing region in a live process. JIT runtimes, `memfd`, unlinked files, loaders, and injected code can all produce executable VMAs that remain invisible to ordinary executable-path inventory.

Alpha2 adds bounded metadata visibility without reading process contents or expanding Rescue into a memory dumper.

## Scope

Included:

- read-only `/proc/<pid>/maps` collection;
- PID/start-time identity binding;
- executable range, permission, offset, device, inode, and path metadata;
- anonymous, `memfd`, deleted-file, file, and special classification;
- explicit coverage/truncation counters;
- deterministic findings, report/UI/Doctor surfaces, archive observations, and bounded correlation.

Excluded:

- `/proc/<pid>/mem`, `ptrace`, `process_vm_readv`;
- memory contents, dumps, strings, hashing, YARA;
- eBPF or kernel modules;
- process suspension, killing, quarantine, or remediation;
- baseline auto-approval or learned allowlists;
- container/namespace policy expansion.

## Collection design

The collector first builds the normal process inventory. For each bounded process identity it parses `/proc/PID/maps`, retaining executable entries only. The mapping record repeats PID and start-time ticks; the protocol decoder rejects a record that does not match the process payload.

The parser requires exact permissions and numeric fields, bounded path length, a nonempty address range, and a deterministic path classification. The snapshot is cached for a bounded minimum interval to avoid rescanning every high-frequency collector request.

## Classification

```text
empty path                         anonymous
path containing memfd:             memfd
path beginning '['                 special
non-memfd path ending ' (deleted)' deleted file
otherwise                          file
```

The order matters. Linux commonly renders `memfd` mappings with `(deleted)`. Those remain `memfd`; they are not treated as deleted disk files.

## Detection policy

- File/non-W+X special mappings: inventory only.
- New anonymous/`memfd` executable mapping: LOW contextual observation.
- Firefox `[anon:js-executable-memory]` and explicit V8-runtime `[anon:v8]` W+X mappings: INFO state transition when PID/start-time and executable identity match the bounded runtime policy.
- A path label alone is never trusted; unknown or mismatched executables remain unexplained W+X.
- Other W+X mappings: MEDIUM finding grouped by PID/start-time identity.
- Deleted file-backed executable mapping: MEDIUM finding grouped by PID/start-time identity.
- Network activity by that exact identity while an unexplained W+X or deleted-file finding is active: HIGH incident. Expected JIT W+X alone is not sufficient.

New-mapping comparison is suppressed when either snapshot has incomplete coverage. Existing findings are not resolved while the same process identity remains and current coverage is incomplete.

## Coverage and bounds

The snapshot reports every relevant bound and omission category. `available=true` does not mean every process was readable. Doctor, dashboard, report, and visibility findings expose unreadable/skipped processes and record/line truncation.

A clean mapping inventory is therefore only a statement about the represented snapshot—not proof that the kernel or all processes are uncompromised.

## Protocol

Alpha2 uses collector protocol v10 (`RSCA`) and snapshot schema v8. The payload is binary/base64 inside the exact JSON envelope. Both encoding and decoding validate:

- process and retention arithmetic;
- class totals and retained subsets;
- availability/truncation claims;
- mapping classification consistency;
- PID/start-time identity;
- canonical ordering and duplicates.

Process-event v4, network-event v3, archive v1, baseline v2, observation v1, evidence v3, watch descriptor v1, and RWS1 remain unchanged.

## Acceptance criteria

- Real anonymous W+X, executable `memfd`, and deleted-file fixtures are detected.
- Process-bound Firefox/V8 JIT labels are informational while spoofed/mismatched labels remain unexplained.
- `memfd (deleted)` is not promoted as a deleted-file finding.
- W+X/deleted findings resolve only under complete enough coverage or after the process identity disappears.
- Memory/network correlation never crosses PID start-time identity.
- Report and archive retain the relevant metadata and signals.
- Collector remains read-only, shell-free, external-process-free, bounded, and private-key-free.
