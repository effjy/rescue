# Rescue 0.7.12 Field Review — FAILED / NOT APPROVED

Release reviewed: **exact Rescue 0.7.12 — Assessment Validity v1**

Status: **FIELD-FAILED / UNAPPROVED / NOT PROMOTABLE / NEVER DEVELOPMENT PARENT**.

The owner field watch exposed a baseline observation-plane asymmetry. `rescue baseline create`
ran direct scans as the ordinary user, while normal monitoring compared the approved baseline
against the verified root collector. Files such as `/etc/shadow` and `/etc/sudoers` could be
recorded as `sha256=unreadable` during baseline capture and then appear as real privileged hashes
at runtime, creating false critical-file drift. Root-only persistence entries and collector mount
namespace rows could similarly appear as false additions. The field score was therefore materially
distorted even though Assessment Validity v1 itself correctly surfaced DEGRADED coverage.

The same field run also showed that HTML report presentation could say `Ed25519 signed` merely
because an evidence-key path was configured even when Evidence signing later failed. The HTML
report itself was created; the signed Evidence bundle failed because the configured private-key
path could not be opened.

Recovery rule: **do not patch exact 0.7.12 in place and do not use it as a development parent.**
Reconstruct the repair from exact owner-approved/canonical Rescue 0.7.11, reapply Assessment
Validity v1, then add the narrow observation-plane/default-workflow hotfix. That reconstructed
candidate is Rescue 0.7.12a.
