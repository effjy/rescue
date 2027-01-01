# Rescue 0.7.15a — Owner native-Ubuntu field review

Status: **OWNER-APPROVED / PASS**.

The owner ran `rescue baseline setup` on native Ubuntu. Baseline collection completed 30/30 seconds through one verified-root-collector transaction, the candidate baseline was explicitly approved and became SIGNED/VALID, and the decisive systemd journal showed one collector instance for the baseline transaction followed by a normal post-transaction idle exit with no rapid activation loop and no `start-limit-hit`. This closed the 0.7.15 baseline collector lifecycle defect for the 0.7.15a hotfix scope.

Exact approved parent identities are recorded in the private RESTORE handoff and external release checksum file; this historical field note is informational and does not alter the immutable 0.7.15a bytes.
