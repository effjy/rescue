# Rescue 0.7.18 Security Notes

## Current security posture

This file is a **current-release** security summary for Rescue 0.7.18. Historical security/design notes under `docs/` intentionally preserve the version/schema context of the release that produced them. Current machine-checked release/schema values live in `docs/current-contract.md`.

0.7.18 is a narrow configuration upgrade-consistency slice. It does not expand collector protocol/read authority, capabilities, filesystem-write authority, remediation or enforcement. Existing `/etc/rescue/rescue.conf` is deliberately preserved during upgrades; the installer refreshes a separate package-owned `/etc/rescue/rescue.conf.defaults` so new defaults are visible without overwriting administrator choices. The built-in `--dump-default-config` output is generated from the same authoritative source as the packaged example, eliminating stale independent version labels. The 0.7.17 collector-availability hardening and 0.7.16 production ELF mitigations remain mandatory.

## Privilege boundary

The interactive application is unprivileged. The root collector is a separate read-only service with a restrictive systemd sandbox. The packaged policy retains only the capabilities and visibility needed by existing observation paths, and denies broad mutation/control classes such as module operations, mounting, BPF/perf use, process-control syscalls and other enforcement-oriented authority.

Collector peer identity and protocol/snapshot compatibility are checked explicitly. A privileged observation failure must not silently become an equivalent trusted observation through a weaker path when the relevant assessment/baseline contract requires the root collector.

## Baseline trust and assessment validity

A signed baseline is a statement of operator-approved reference state, not proof that the reference host was benign. Normal baseline create/update/setup obtains policy-sensitive state from the verified root collector so it is comparable to runtime privileged observations.

Assessment Validity is intentionally independent from the Triage signal score. A high score does not mean a host is clean, and `VALIDATED` does not mean a host is clean. Missing trusted baseline, privileged observation, event/evidence continuity or selected required coverage can degrade or invalidate stronger conclusions.

## Descriptor-bound file and symlink fingerprints

For regular files, Rescue 0.7.13 and later avoid the former metadata/hash pathname race by opening once with `O_NOFOLLOW|O_CLOEXEC`, hashing the same descriptor and checking object/security-relevant metadata stability with `fstat()` before and after hashing. A moving object is represented as `sha256=unstable`; Rescue suspends the stronger drift claim rather than treating uncertainty as confirmed drift or confirmed stability.

For symlinks, Rescue retains the 0.7.15 behavior and opens the symlink object with `O_PATH|O_NOFOLLOW|O_CLOEXEC`, binds metadata to that descriptor with `fstat()`, reads target text using Linux descriptor-relative `readlinkat(fd, "", ...)`, rechecks descriptor metadata, and confirms the final pathname still denotes the same link object. A race or unverifiable object transition becomes `target=unstable`; generic fingerprint-instability handling then makes the comparison indeterminate rather than confirmed drift or confirmed stability.

## Evidence and nonclaims

Evidence hashes, signatures, indexes and archive checks establish integrity/binding properties only within their documented trust assumptions. They do not establish malware guilt or host cleanliness by themselves.

Rescue does not infer causal writer identity from temporal proximity, does not promote socket/conntrack correlation into process-caused-network proof, and does not convert Effect Obligation Ledger debt into malware probability. Unsupported causality, incomplete coverage and indeterminate observations remain explicit.

## Current checked contract

Rescue 0.7.18 automatically checks that current documentation agrees with source constants for release version, collector protocol/snapshot, process/network event schemas, Resource Meter, Bounded Negative Claim, Effect Obligation Ledger, Assessment Validity, baseline, Evidence/index and observation archive schemas. The check intentionally excludes historical release notes and validation records from synchronization so their historical statements are not rewritten.

See `ARCHITECTURE.md`, `docs/current-contract.md`, `docs/collector-protocol.md`, `docs/0.7.18-configuration-upgrade-consistency.md`, `docs/0.7.17-collector-client-availability.md`, `docs/0.7.14-documentation-schema-consistency.md`, `docs/0.7.15-descriptor-bound-symlink-inspection.md` and `docs/0.7.16-production-binary-hardening.md`.
