# Alpha8a package-classification hotfix

## Problem

An Alpha8 runtime report recorded 106 checksum matches, 434 `owned-unverified` entries, 500 `unowned` entries, zero mismatches, and zero missing files. Despite that, Alpha8 generated 934 medium “failed verification” findings and reduced the integrity score to zero.

The issue was not a package compromise. The runtime logic treated every package state other than `ok` as a verification failure.

## Correct semantic model

| State | Meaning | Active integrity finding |
|---|---|---|
| `ok` | Recorded dpkg checksum matched | No |
| `mismatch` | Recorded checksum differs | HIGH |
| `missing` | Checksum-tracked file is missing or unreadable | HIGH |
| `owned-unverified` | Dpkg owns the file but provides no usable checksum | No; coverage only |
| `unowned` | No dpkg package owner was found | No; inventory/policy input |
| unknown | State encoding is not recognized | One aggregate LOW coverage finding |

Dpkg ownership and checksum availability are different properties. A package can own a file without shipping a checksum for it. Locally generated configuration, host keys, user startup files, `/usr/local` tools, and systemd enablement links can also be legitimately unowned.

## Finding separation

Checksum facts and operator policy are intentionally separate:

- `package-integrity` means a live checksum mismatch or missing/unreadable checksum-tracked file.
- `package-policy` means current inventory differs from an operator-signed baseline.
- `package-coverage` means the classification backend or encoding is incomplete.

A signed baseline cannot suppress a live checksum failure. Conversely, a coverage-only state does not become a checksum failure merely because no baseline is configured.

## Correlation

The checksum incident rule now requires typed metadata:

```text
source=package-integrity
finding_state=active
integrity_failure=true
```

Signed policy drift uses its own case:

```text
global:package-policy-drift
```

This prevents coverage metadata from producing a high-confidence integrity incident.

## Scoring

The previous score subtracted a severity penalty for every active file finding. That made one noisy category dominate the entire score.

Alpha8a applies the highest active severity once per category:

```text
HIGH   -25
MEDIUM -10
LOW     -3
INFO     0
```

The detailed finding count still shows breadth. The score now reflects affected categories rather than multiplying the same signal hundreds of times.

## Compatibility

No protocol or file-format migration is required:

- collector protocol v5 unchanged
- collector snapshot schema v3 unchanged
- baseline schema v2 unchanged
- evidence schema v2 unchanged
- existing signed baselines remain usable

Both binaries should be reinstalled together to ensure the same displayed version and runtime logic.
