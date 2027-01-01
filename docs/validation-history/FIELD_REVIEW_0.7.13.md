# Rescue 0.7.13 Owner Field Review

Exact Rescue 0.7.13 — Descriptor-Bound File Fingerprinting v1 — was owner-approved after native Ubuntu field artifact `watch-0.7.13.tar.gz`.

Field artifact: 1,152,691 bytes; SHA-256 `3697d4de8df584fce895093b67798a733224e71d65cc6a1654f16bde374e5c53`.

The finalized archive contained 4,727 contiguous observations across 2 segments with 1 rotation and 0 write failures. Evidence contained 4,722 records with 0 omissions. Independent replay recomputed the Evidence hash chain, report binding, segment/checkpoint/index hashes and archive↔Evidence observation equality.

The new descriptor-bound fingerprint path produced no `sha256=unstable`, no `file-fingerprint-indeterminate`, and no bogus critical-file or persistence drift on the stable field host. The existing signed baseline remained `SIGNED/VALID`. Collector restarts/reconnects were 0/0; process telemetry recorded 5,522 events with true loss 0 and network telemetry 360 events with true loss 0.

The report retained known conservative coverage semantics: Assessment Validity remained DEGRADED for incomplete persistence watcher coverage, and one Effect Ledger obligation was suspended due to transient socket-object witness unavailability with zero unresolved debt. These were not attributed to the 0.7.13 fingerprint slice.

The Evidence artifacts carried Ed25519 signatures, but the evidence public key was not included in the field bundle, so independent review did not claim a replay of public-key signature authenticity. Internal hash/signature structures and report binding were verified.

Owner explicitly approved exact 0.7.13. Exact frozen bytes were promoted unchanged to canonical/immutable and became the sole approved development parent.
