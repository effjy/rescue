# Alpha8: reviewable policy, recursive watches, and evidence rotation

## Why this release exists

Alpha7 made persistence/package state signable. Alpha8 makes that policy safer to maintain and makes long-running evidence export practical.

## Baseline diff

`baseline diff` first verifies the approved baseline signature and host binding. The default scope compares only signed persistence/package maps. `--all` additionally collects listeners, remotes, modules, mounts, executable paths, critical hashes, sysctls, and kernel taint after calibration. JSON output is mode `0600` and contains UUIDs, scope, summary counters, and each old/new value.

## Baseline update

`baseline update` never signs. It verifies the source, collects a fresh candidate, assigns a new UUID and `reviewed-update-from:<source UUID>` provenance, clears approval/signature fields, and writes a JSON diff. The operator must inspect both files and invoke `baseline approve` separately.

## Watch continuity

Recursive inotify reduces blind spots created by watching only top-level directories. It is still bounded and lossy by design. Rescue reports queue overflow, watch eviction, enrollment failure, and watch-limit exhaustion, then rebuilds the tree. Snapshot comparison catches persistent changes that occurred during a blind interval.

## Evidence rotation

Periodic checkpoints have no HTML report binding and are intended as signed continuity segments. Manual `R` evidence remains bound to the generated report. Every periodic segment is atomically written with mode `0600`; rotation occurs only after a successful write and checkpoint hash is available.

## Non-goals

- automatic baseline approval;
- automatic remediation;
- pretending inotify is kernel-audit completeness;
- replacing package/repository cryptographic verification;
- eBPF deployment in this release.
