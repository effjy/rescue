# Chained evidence and signed reports

Each observation is chained through SHA-256 over its canonical JSON and previous record hash. Bounded eviction advances a signed retained-chain anchor and increments `dropped_records`.

## Evidence schema v3

Schema v3 retains v2 segment continuity and additionally signs:

- collector session UUID;
- collector start time;
- collector restart count observed by the monitor.

This binds a checkpoint to the collector continuity context used to produce it. Modifying those fields invalidates the Ed25519 signature.

Schema-v1 and schema-v2 bundles remain verifiable. Only v2/v3 bundles carry multi-segment continuity fields.

## Periodic export

```bash
rescue --evidence-key PRIVATE.pem --evidence-dir DIRECTORY --evidence-rotate 900
```

## Manual report evidence

Press `R` to write an HTML report plus `REPORT.html.evidence.jsonl`. The checkpoint commits to the report path and SHA-256.

## Verification

```bash
rescue evidence verify REPORT.evidence.jsonl --key PUBLIC.pem
rescue evidence verify-chain SEGMENT0 SEGMENT1 ... --key PUBLIC.pem
```

Verification checks record links, counters, segment order/anchors, signature/key ID, collector-session binding for v3, and normally the report hash.
