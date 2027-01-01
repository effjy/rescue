# Alpha9 design: task-aware process reconciliation

## Field finding

A real Alpha8a report listed a long-running local `sentinel-daemon` and four Firefox content processes as persistent `/proc`-only PIDs. Manual inspection showed valid executable paths, UIDs, parents, command lines, and cgroups. All processes were benign and multithreaded.

The original assumption was that they simply predated collector startup. Source review and a field-shaped regression exposed the deeper defect: CN_PROC exit records contain both `process_pid` (task ID) and `process_tgid` (process ID). Alpha8a erased the TGID for every exit, including worker-thread exits. Once any Firefox worker thread exited, the full Firefox process identity disappeared from Rescue's event cache.

## Corrective architecture

1. Preserve task PID and TGID separately in process-event schema v2.
2. Treat thread-only fork/exit records as task lifecycle, never process creation/removal.
3. Identify processes using PID plus `/proc` start-time ticks.
4. Seed process state from a synchronized snapshot and collector event watermark.
5. Reconcile state with bounded counters and explicit origins.
6. Report metadata-rich diagnostics with graded severity.

## Security rationale

Ignoring a discrepancy entirely would weaken hidden-process detection. Treating every discrepancy as HIGH produced false alarms and a disproportionate score penalty. Alpha9 preserves the signal but separates:

- expected initial state;
- task lifecycle;
- ordinary event omission with readable metadata;
- PID reuse;
- stale event cache state;
- persistent incomplete metadata under healthy privileged visibility.

Only the final category can escalate to HIGH by itself.

## Regression obligations

The Alpha9 test must prove:

- a worker-thread exit cannot erase its TGID;
- a leader exit does remove the process;
- pre-subscription processes are accepted/restored informationally;
- readable event omissions never become HIGH;
- incomplete metadata may become HIGH after repeated healthy scans;
- stale event-only entries are pruned without an active security finding;
- protocol v6 preserves task IDs, start time, command line, cgroup, netns, subscription ticks, and watermark.
