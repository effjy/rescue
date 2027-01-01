# Rescue 0.7.7a Field Review — hotfix improvements proven / aggregate-loss count defect

## Field artifact

The owner installed exact frozen Rescue 0.7.7a on native Ubuntu; installation and `rescue doctor` passed, then supplied a long qualification watch.

- artifact: `lwatch-0.7.7a.tar.gz`
- size: 29,893,770 bytes
- SHA-256: `5387df66fd5b8c7a731b19aaba3f341fb1828802677c085628f2df5eda3edfb0`
- duration: approximately 4h29m
- archive: 164,792 contiguous observations; 23 segments / 22 rotations / 0 write failures
- Evidence: 161,360 records; 4 segments / 0 omissions; report binding verified
- collector restarts/reconnects: 0/0; client request failures: 0
- final bounded process ring evictions: 141,050; network ring evictions: 5,151
- genuine process loss: 4 CN_PROC sequence gaps; genuine network loss: 0

## Good corrections independently proven

1. Ring turnover no longer masquerades as loss. Before the first genuine CN_PROC gap, BNC loss facets remained satisfied while process ring eviction was already nonzero and large.
2. Effect Ledger process-stream health was not poisoned merely by ring turnover; process-lifecycle suspension began only after genuine process loss appeared.
3. Executable-memory coverage semantics are corrected: 388 obligations observed under indeterminate/incomplete memory coverage were all `suspended`, `debt_active=false`, `debt_class=none`; zero became unresolved debt.

## Field defect / reason 0.7.7a is not promotable

The shared 0.7.7a loss helper double-counts genuine producer loss components. `ProcessEventBatch::droppedEvents` already aggregates kernel sequence gaps, socket-drop events and overruns; `NetworkEventBatch::droppedEvents` already aggregates kernel overruns. 0.7.7a then adds those component counters again.

Observed BNC process-loss progression therefore became 2,4,6,8 for 1,2,3,4 genuine CN_PROC gaps, while canonical process telemetry correctly reported total loss 4. Final `process_event_loss_in_window=8` is numerically false. The boolean fail-closed decision remains conservative/correct (nonzero loss suspends dependent claims), but the machine-readable evidence count is wrong.

Exact 0.7.7a is therefore **FIELD-FAILED / UNAPPROVED / NOT PROMOTABLE / NEVER PARENT**. Its good semantic corrections may be reimplemented in a new hotfix derived only from exact approved 0.7.7; the failed candidate itself is never a development parent.
