# Kernel network events and bounded correlation

## Backends

`auto` attempts `NETLINK_NETFILTER` conntrack and always retains `/proc/net` reconciliation.

- `conntrack+proc-net-delta`: kernel connection events plus listener/reconciliation sampling;
- `proc-net-delta`: bounded sampling fallback;
- `snapshot`: direct monitor mode without collector event stream.

Conntrack NEW and DESTROY messages provide IPv4/IPv6 TCP/UDP tuples. Rescue enriches them against a near-time attributed socket snapshot when possible. Event origin is preserved in every observation.


## 0.5.2 exact owner identity boundary

Network-event schema v4 carries `(PID,start-time-ticks)` for every retained owner. This prevents
late PID-only joins across process reuse. Proc-net delta events retain direct observed socket-state
ownership evidence. Conntrack NEW/DESTROY tuples can be correlated to a near-time procfs socket by
endpoint, but conntrack does not provide the procfs socket inode or process identity; RESCUE therefore
labels that relationship as endpoint correlation and keeps `network_activity_causal_attribution`
`not_claimed`.

## Loss semantics

The batch reports cumulative ring evictions separately from kernel receive/parser overruns. Eviction alone is not loss. Rescue computes exact client cursor loss only when the requested sequence is older than the first retained event; actual cursor loss or kernel overruns create a visible `network-event-loss` finding. Periodic snapshots reconcile current state but cannot reconstruct every missing historical event.

## Correlation

The engine is deterministic and bounded. Alpha8 refines the generic conntrack fan-out rule: it requires one exact PID plus start-time identity opening at least three conntrack-observed connections to distinct remote endpoints within the correlation window. The incident ID includes the start-time identity and signals `kernel-network-events`, `multiple-remote-endpoints`, and `exact-process-identity`. Sustained matching activity inside the same window is one occurrence episode.

Narrowly recognized packaged browser executables do not create the standalone generic fan-out case. This is workload context, not trust: arbitrary browser-looking paths fail closed, raw network observations remain intact, and stronger suspicious-path or executable-memory/network correlations are never suppressed. See `alpha8-correlation-noise-reduction.md`.

`tests/fixtures/correlation-replay.jsonl` is replayed through the production JSON parser and correlation engine.

## Beta1 incident lifecycle

Cases are retained after their supporting state disappears. After `correlation.resolve_seconds` with no active supporting finding, a case becomes resolved with a timestamp and reason. New matching evidence reopens the same case and increments its occurrence count. Reports separate active incidents from total retained cases.
