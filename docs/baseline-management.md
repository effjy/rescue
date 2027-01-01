# Baseline management — schema v2

Rescue creates baseline schema version 2. Schema-v1 files remain readable and their original signatures remain verifiable.

## Signed content

Schema v2 signs the schema-v1 inventory plus persistence-sensitive path fingerprints, setuid/setgid/capability state, APT source/trust/Release metadata, dpkg status, and package consistency/ownership state.

## Initial workflow

```text
create unsigned candidate → inspect → approve/sign → verify → monitor
```

Never approve a baseline solely because Rescue created it; active compromise during collection can be learned as normal.

## Review existing policy

Alpha8 adds a read-only comparison:

```bash
rescue baseline diff approved.json --key baseline-public.pem
rescue baseline diff approved.json --key baseline-public.pem --output diff.json
```

The default scope is signed persistence/package policy. `--all` performs calibrated full-inventory collection.

## Create a replacement candidate

```bash
rescue baseline update approved.json --key baseline-public.pem \
  --output candidate.json --diff-output candidate.diff.json
```

The source is verified first. The output has a new UUID, source provenance, no approval time, and no signature. The command cannot sign because it accepts only the public key. Inspect both outputs, then use `baseline approve` separately if the changes are expected.

## Compatibility

Schema-v1 baselines have no signed persistence/package maps, so monitoring labels their persistence reference runtime-only. To gain signed policy, collect and approve a schema-v2 baseline.

## Operational effect

Legitimate upgrades, APT/keyring changes, repository refreshes, or service edits can differ from approved policy. Diff them, validate provenance outside Rescue when appropriate, then deliberately approve a replacement candidate.
