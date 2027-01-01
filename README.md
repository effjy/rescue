# Rescue 0.7.18

**[Latest release · 0.7.18-r1](https://github.com/effjy/rescue/releases/tag/v0.7.18-r1)** · [Source archive (.tar.gz)](https://github.com/effjy/rescue/releases/download/v0.7.18-r1/rescue-0.7.18-main-f6ad08d.tar.gz) · [SHA-256 checksum](https://github.com/effjy/rescue/releases/download/v0.7.18-r1/rescue-0.7.18-main-f6ad08d.tar.gz.sha256)

The `r1` source package includes build and test fixes. The application still reports `0.7.18`.

## Configuration Upgrade Consistency v1

Rescue 0.7.18 is a narrow configuration-upgrade consistency slice built from exact owner-approved/canonical Rescue 0.7.17. `rescue.conf.example` is now the single authoritative source for the built-in defaults printed by `rescue --dump-default-config`, eliminating the stale independent 0.4.x labels and hand-maintained duplicate default text. Existing administrator configuration remains preserved during upgrades, while the current package defaults are always installed beside it as `/etc/rescue/rescue.conf.defaults` for explicit review/diff.

Doctor now applies the same complete default operator profile as bare Monitor when the baseline/public-key/evidence-private-key files created by `rescue baseline setup` are present. Collector protocol v13, snapshot schema v13, privileges/sandbox, baseline/Evidence formats, observation semantics, scoring, detector logic, remediation authority, 0.7.17 client-availability hardening and 0.7.16 ELF hardening remain unchanged.

### Fast operator workflow

The normal operator workflow remains unchanged:

```bash
rescue baseline setup
```

Review the captured inventory and type `APPROVE`. After setup, start a signed Watch with:

```bash
rescue
```

Explicit long-form baseline/key commands remain supported.

### Current documentation contract

The current release/schema summary is `docs/current-contract.md`. `ARCHITECTURE.md`, `SECURITY.md`, `BUILDING.md`, `UPGRADING.md`, `SAVEPOINT.md`, the current CHANGELOG entry, `docs/README.md`, and `docs/collector-protocol.md` are treated as current/normative surfaces.

Historical versioned design notes and `docs/validation-history/` intentionally keep the version/schema statements that were true when they were written. They are not rewritten to look current.

`tests/check_documentation_consistency.py` derives current values from `VERSION` and C++ source headers and rejects mismatches. The checker runs through `make check`, `package-check`, and therefore `release-check`.

### Current live contract

Collector protocol v13, Snapshot schema v13, Process/Network event schema v4, Resource Meter schema v4, BNC schema v1, Effect Obligation Ledger schema v1 and Assessment Validity schema v1 remain unchanged. Baseline schema v2, Evidence schema v3/index v1 and observation archive schema v1 also remain unchanged.

### Security boundary

The collector remains read-only and separately confined. No capability, read class, filesystem-write authority, remediation, quarantine, process control, firewall mutation, BPF/LSM/perf path or enforcement authority is added. Regular-file descriptor-bound fingerprinting from 0.7.13 remains unchanged. Symlink target inspection is now descriptor-bound with `O_PATH|O_NOFOLLOW` and descriptor-relative `readlinkat()`, with unstable races represented as indeterminate rather than drift.

See `docs/0.7.18-configuration-upgrade-consistency.md`, `docs/0.7.17-collector-client-availability.md`, `docs/0.7.16-production-binary-hardening.md`, `docs/0.7.15-descriptor-bound-symlink-inspection.md`, `docs/current-contract.md`, `ARCHITECTURE.md`, `SECURITY.md`, and `docs/collector-protocol.md`.
