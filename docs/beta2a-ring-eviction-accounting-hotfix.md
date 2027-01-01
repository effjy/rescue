# Beta2a ring-eviction accounting hotfix

## Field trigger

A 2-hour Beta2 watch reported 54,881 process-event `ring_overwrites`, while kernel connector gaps, socket drops, and netlink overruns were all zero. The count closely matched total event production minus the 65,536-record ring capacity.

## Root cause

Beta2 incremented a cumulative counter whenever the bounded collector ring evicted its oldest already-retained record. It then added that counter to `droppedEvents`, even when the active client had already consumed the evicted record. Normal retention turnover was therefore misclassified as telemetry loss.

The quieter network-event ring used the same accounting pattern and could eventually produce the same false alert.

## Correct semantics

Beta2a separates four concepts:

1. **Kernel or socket loss:** connector sequence gaps, `ENOBUFS`, or explicit netlink overruns. These are cumulative collector-side loss.
2. **Ring eviction:** an old record leaves a bounded retention ring. This is capacity telemetry, not loss by itself.
3. **Client cursor loss:** the client asks after sequence `C`, but the first retained sequence is `F` and `F > C + 1`. Exact unavailable events are `F - C - 1`.
4. **New client seed:** cursor zero does not reinterpret historical ring turnover as loss.

The monitor reports collector-side loss, exact client cursor loss, and ring evictions separately. Only the first two activate loss findings.

## Wire changes

- Collector protocol v9 (`RSC9`)
- Snapshot schema v7
- Process-event batch/record schema v4
- Network-event batch/record schema v3

Both binaries must be upgraded together.

## Regression contract

Tests prove that:

- exceeding ring capacity increments eviction telemetry;
- a current cursor still receives later records with zero loss;
- cursor zero does not claim historical loss;
- a deliberately stale cursor computes the exact unavailable count;
- process and network batch encodings preserve eviction telemetry without adding it to dropped-event totals.
