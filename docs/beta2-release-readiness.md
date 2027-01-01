# Rescue 0.3-beta2 — Release Readiness

Beta2 is a stabilization slice derived only from the exact owner-approved `0.3-beta1a` archive.
It adds no sensor, detector, correlation policy, collector protocol, persistent schema, remediation,
or raw-memory capability.

## Goal

Make the installed product coherent across upgrade, boot-time runtime-directory recreation, and
explicit uninstall before the 0.3 line advances to RC territory.

## Changes

1. `verify-install` now verifies the installed Rescue/collector payloads are direct regular files
   with root-owned package modes and both binaries report the exact current release identity.
2. Staged installation verifies binary identity and payload modes, preserves administrator config
   across reinstall, and proves staged uninstall removes managed payloads while preserving config.
3. Boot-recreation regression starts with `/run/rescue` absent and proves tmpfiles recreates the
   runtime directory with the required `0750` contract (exact `root:rescue` in privileged tests).
4. Live `make uninstall` now stops/disables socket activation and the collector service before
   removing managed files, daemon-reloads systemd, resets stale service failure state, removes the
   runtime directory only when it is an empty direct directory, and preserves `/etc/rescue/rescue.conf`.
5. The Beta Stability Contract locks these release-readiness assumptions so later 0.3 candidates
   cannot silently regress them.

## Security and compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2, observation
v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 remain unchanged. The collector
remains root, read-only, bounded, shell-free, fork/exec-free, external-process-free, key-free, and
peer-credential validating.

The `rescue` group remains an administrator trust decision. Installation and uninstall do not add
or remove users from that group. Configuration is preserved on uninstall by design.
