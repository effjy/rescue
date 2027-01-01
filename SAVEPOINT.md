# Rescue 0.7.18 SAVEPOINT

Release: **0.7.18 — Configuration Upgrade Consistency v1**  
Parent: **exact owner-approved Rescue 0.7.17**  
Status: **frozen reviewer-qualified candidate; owner field approval required before promotion**

0.7.18 is a deliberately narrow configuration lifecycle child of exact owner-approved0.7.17. `rescue.conf.example` is the authoritative default configuration and is embedded into the application through a deterministic generated header. `rescue --dump-default-config` is required to be byte-identical to that packaged file; stale hard-coded release labels are removed from the configuration heading.

System installation still preserves an existing administrator-owned `/etc/rescue/rescue.conf`. Each install refreshes a separate package-owned `/etc/rescue/rescue.conf.defaults` and, when preserving an existing config, prints both paths plus a direct diff command. Uninstall removes the package-owned sidecar but leaves the administrator config untouched.

Doctor uses the same complete default operator profile as bare Monitor when the default signed baseline/public-key/evidence-private-key profile exists and no explicit paths override it.

Collector protocol/schema, privileges, systemd collector sandbox, observation behavior, baseline/Evidence formats, scoring/detection/remediation semantics, 0.7.17 client-availability hardening and 0.7.16 production ELF hardening remain unchanged.

`RESTORE.md` is private recovery state and **must not** be packaged in release archives.
