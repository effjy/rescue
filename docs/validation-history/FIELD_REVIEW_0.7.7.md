# Rescue 0.7.7 Field Review — approval and post-approval long-soak regression

## Approval field artifact

The owner explicitly approved exact frozen Rescue 0.7.7 after a native Ubuntu installation/Doctor/watch run and supplied `watch-0.7.7.tar.gz`.

- artifact: 701,561 bytes
- SHA-256: `5f2e88983eea1f8e239577e388b5c0385e15a43b70fb4f68240fe618bd001352`
- finalized archive: 2,758 contiguous observations, 2 segments / 1 rotation / 0 write failures
- Evidence: 2,756 records / 0 omissions / report VERIFIED
- collector restarts/reconnects: 0/0; client/server response failures: 0
- process/network true loss: 0
- K/F challenges: PASS
- final socket objects 18/18 bound; ownership 18/18 coherent
- executable-memory provenance 12/12 coherent; persistence positive seams 0
- final Effect Obligation Ledger: 30 current obligations, all reconciled, zero debt, zero suspended

The natural approval watch did not create a post-calibration outside-baseline TCP listener; the positive 0.7.7 listener path remained integration-qualified by the pre-freeze loopback regression. No 0.7.7 release defect was identified in the approval artifact, and exact 0.7.7 bytes were promoted unchanged.

## Post-approval long-soak artifact

A later overnight watch exposed a conservative/fail-closed semantics defect without invalidating archive/Evidence integrity.

- artifact: `watch-long-watch.tar.gz`
- size: 27,470,081 bytes
- SHA-256: `fb1e8a00cdc9f51b93e701969634fe25b494d69a8608166c808bd511127a1c02`
- duration: approximately 10.52 hours
- archive: 136,598 contiguous observations, 44 segments / 43 rotations / 0 write failures
- Evidence: 136,588 records, 3 segments / 0 omissions / report VERIFIED
- true process loss: 0; true network loss: 0
- bounded process ring evictions: 183,639; bounded network ring evictions: 5,593
- RIVET delta checkpoints: 7,054; reset/wrap 0; delta omissions 0

Two manifestations of one observation-degradation invariant defect were confirmed in exact 0.7.7 source:

1. BNC loss accounting and Effect Ledger process-stream health treated normal bounded ring turnover as observation loss/stream failure even though kernel/socket/cursor loss remained zero.
2. During transient incomplete executable-memory coverage, Effect Ledger could create soft unexplainedness debt even though the 0.7.5 ledger contract requires indeterminate provenance/coverage to suspend assessment with debt inactive.

These defects are fail-closed: they increase suspension/debt conservatism and do not create malware probability, entity guilt, authorization, enforcement, or a false host-clean claim. Exact approved 0.7.7 remains immutable; correction requires a new hotfix derived only from it.
