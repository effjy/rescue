# Rescue 0.7.15 post-approval field lifecycle finding

Exact Rescue 0.7.15 was owner-approved after its descriptor-bound symlink field gate. A later operator baseline-generation workflow exposed a collector lifecycle availability defect.

Observed journal behavior on 2026-09-03:

- collector instances started through systemd socket activation;
- each logged `exiting after idle watch-lease timeout` and systemd logged `Deactivated successfully`;
- five closely spaced activations around 19:30:22–19:30:31 were followed by `Start request repeated too quickly` and `Failed with result 'start-limit-hit'`;
- baseline setup then observed the collector socket as unavailable and failed closed rather than falling back to an unprivileged baseline plane;
- no segfault, OOM kill, assertion failure, or abnormal process exit was present in the supplied journal.

Disposition: confirmed availability/lifecycle defect in the baseline calibration workflow; not a baseline-integrity bypass and not a collector crash. Exact 0.7.15 remains immutable historical evidence. Corrective child: Rescue 0.7.15a — Baseline Collector Lifecycle Hotfix.
