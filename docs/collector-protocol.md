# Rescue collector protocol version 13

Protocol v13 uses a local Unix `SOCK_SEQPACKET` socket, `SO_PEERCRED`, bounded logical frames, and
48 KiB fragmentation. Header magic remains `RSCA` (`0x52534341`). Version 13 is the current
application/collector compatibility boundary.

## Message types

```text
1/101 ping/pong
2/102 snapshot
3/103 process-event batch
4/104 network-event batch
5/105 watch lease
199   error
```

## Why v13

Rescue 0.5.9 advanced the collector snapshot from v8 to v9 so privileged persistence inventory could
report bounded typed per-surface coverage metadata. Protocol v13 prevents a v12 client/collector from
silently mixing the older snapshot contract with those fail-closed persistence-coverage semantics.
No new message type or collector mutation authority was introduced by that boundary.

## Historical v12 boundary

0.5.2 upgraded network-event batch/record schema from v3 to v4 so attributed socket owners carry
nonzero `/proc/<pid>/stat` start-time ticks. Protocol v12 prevented PID-only/strong-owner contracts
from being silently mixed.

## Watch lease and activation lifecycle

A monitor watch opens message type 5 with payload `{}` and holds the same connected
`SOCK_SEQPACKET` descriptor after the collector acknowledges type 105 with `{"status":"leased"}`.
EOF, hangup, error, unexpected data, or peer death releases the lease.

The server retains at most 64 leases. Periodic `/proc/net` delta sampling runs only while at least one
lease exists. With the packaged systemd unit, the last lease closing starts a 1,000 ms idle deadline
and the collector exits successfully; the systemd socket remains active. One-shot requests refresh
the same bounded idle deadline. Client and server retain the existing root-peer/`SO_PEERCRED` checks.

The service validates exactly one systemd activation fd at descriptor 3 using
`LISTEN_PID`/`LISTEN_FDS`, `SO_TYPE`, `SO_ACCEPTCONN`, Unix address family, and the configured path.
It never unlinks an inherited manager-owned socket.

## Current schemas

- Collector snapshot: **v13**
- Process-event batch/record: **v4**
- Network-event batch/record: **v4**
- Resource Meter: **v4**

Snapshot evolution within protocol v13 is explicit:

- **snapshot v9 / Rescue 0.5.9** — bounded typed persistence-surface coverage metadata;
- **snapshot v10 / Rescue 0.7** — Resource Meter schema v1 inventory/current samples;
- **snapshot v11 / Rescue 0.7.1** — Resource Meter schema v2 delta/reset/freshness windows;
- **snapshot v12 / Rescue 0.7.2** — Resource Meter schema v3 exact cgroup principal-set membership;
- **snapshot v13 / Rescue 0.7.3** — Resource Meter schema v4 stable accounting-scope delta binding.

Rescue 0.7.4 through 0.7.14 retain protocol v13, snapshot v13 and Resource Meter v4.

Snapshot v13 retains bounded process, socket, executable-memory and persistence payloads and the
persistence-surface coverage ledger. Resource Meter v4 can bind a comparable cgroup-scoped delta to
an exact principal membership set only when the same exact membership is defensible at both endpoints.
That binding is membership-at-both-endpoints evidence, not per-principal quantitative allocation or
resource causality.

Socket owners remain encoded with exact process-generation context. Missing or stale owner identity
must not be upgraded into a strong ownership claim.

Network-event v4 transmits each attributed owner's PID, start-time ticks and bounded owner context.
A nonpositive PID or zero start-time identity is rejected by the decoder.

## Executable-memory record

The current snapshot retains the bounded executable-memory payload introduced in snapshot v8. Each
record carries:

```text
pid, process_start_time_ticks
start_address, end_address, file_offset, inode
readable, writable, executable, private/shared, deleted suffix
kind, device, bounded path
```

The decoder requires exact PID/start identity in the process inventory, executable permission, a
nonempty range, valid path-derived classification, canonical PID/address order, and internally
consistent counters/truncation semantics.

## Session, cursor, and loss rules

The client stores the collector session UUID. A changed UUID is a restart even if the collector PID is
reused; cursors are reset and state is resynchronized. Kernel gaps, socket drops, netlink overruns,
exact client cursor loss, and bounded ring evictions remain separate. Ring eviction is not loss unless
a requesting cursor falls behind retained sequences.

## Security and causality boundary

Protocol v13 is an observation contract, not authority to remediate. The collector remains
root/read-only/bounded and does not signal processes, manipulate sockets/routes/firewalls, write
persistence, load BPF programs, or enforce policy. Procfs ownership proves only the retained
`socket:[inode]` FD relation inside the in-guest trust model. Conntrack endpoint correlation remains a
separate flow witness and is not promoted to kernel socket identity or process-caused-network proof.

## Compatibility

Live application and collector binaries must agree on protocol v13 **and** the current snapshot schema
v13. Historical persistent artifacts remain governed by their own on-disk schemas. Persistent archive,
baseline, Evidence, watch-session and Proof Capsule formats are separate from the collector wire
contract and retain their documented compatibility rules.
