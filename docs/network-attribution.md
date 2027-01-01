# Process / Socket Ownership Attribution

## Scope

Rescue attributes current listening and established TCP/UDP socket records to visible Linux process generations. Rescue 0.5.2 strengthens the ownership witness from PID-only context to exact `(PID,start-time-ticks)` identity and adds Process / Socket Ownership Continuity v1.

## Data sources

Socket facts come from:

```text
/proc/net/tcp
/proc/net/tcp6
/proc/net/udp
/proc/net/udp6
```

Owner facts come from:

```text
/proc/<pid>/fd/* -> socket:[inode]
/proc/<pid>/status
/proc/<pid>/comm
/proc/<pid>/exe
/proc/<pid>/ns/net
/proc/<pid>/cgroup
```

The join key is the decimal socket inode.

## Structured record

Each retained socket record contains:

- protocol (`tcp4`, `tcp6`, `udp4`, or `udp6`);
- local endpoint;
- remote endpoint;
- normalized state;
- socket inode;
- socket UID from the kernel table;
- listening/connected flags;
- zero or more owners.

Each owner contains:

- PID and exact process start-time ticks;
- parent PID;
- process UID;
- process name;
- executable path;
- parent process name and executable, when visible;
- network namespace link identity;
- cgroup path.

Multiple owners are retained because file descriptors can be inherited, duplicated, or shared.

## Collection ordering and identity stability

Collector snapshots read the process inventory and socket tables, then resolve socket inodes through process file descriptors. For each candidate PID, 0.5.2 re-reads `/proc/<pid>/stat` before FD enumeration and again after it. An ownership edge is retained only when the same nonzero start-time ticks survive the full enumeration window and match the paired process inventory.

The analysis layer evaluates ownership against the process inventory paired with that same socket snapshot, not against an independently timed UI process scan. Process names, executable paths, cgroups, and namespace strings remain bounded context rather than identity keys.

## Attribution counters

`SocketSnapshot` exposes:

- `attributed`: records with at least one owner;
- `unattributed`: records with no resolved owner;
- `multiOwner`: records with more than one owner.

These counters apply only to structured listening or established records, not transient states such as `TIME_WAIT`.

## Detection behavior

A new listening socket outside the approved/ephemeral baseline creates a medium-severity finding. Alpha6 adds owner details to the finding and structured observation context.

New established endpoints are compared with the previous snapshot. The first ten new endpoints in one scan receive individual observations; larger bursts receive a summary after those details.

Alpha6 does not assign malware probability based on a port or destination. Attribution supplies investigation context; existing novelty and path heuristics remain separate evidence.

## Namespace limitation

The collector reads the network tables of its own network namespace. It records the namespace identity of attributed owners but does not yet `setns()` into every discovered namespace. Full container/network-namespace enumeration is deferred.

## Common reasons attribution is unavailable

- the socket closed during collection;
- the owning process exited;
- `/proc/<pid>/fd` was inaccessible;
- the socket is kernel-owned;
- the socket belongs to a network namespace not represented by the collector's `/proc/net` view;
- the descriptor was transferred or ownership changed during the scan.

Unavailable attribution is not itself treated as malicious.

## Tests

- parser tests preserve endpoint, state, UID, and inode;
- protocol tests round-trip owner, parent, namespace, and cgroup metadata;
- `test_network_attribution` creates a real loopback listener and verifies inode-to-exact-PID/start ownership plus a coherent 0.5.2 continuity relation;
- collector integration starts a separate listener process and verifies its endpoint and PID appear in the generated report.


## Alpha6b1 event layer

Current attribution snapshots now also feed the bounded `proc-net-delta` event stream described in `network-events-correlation.md`. Snapshot ownership remains the reconciliation source and the event layer does not change the point-in-time/race limitations documented above.

## 0.5.2 event and causality boundary

Network-event schema v4 transmits exact owner start-time ticks. Proc-net delta events can therefore
preserve the exact process generation that owned the observed socket state. Conntrack events remain
matched by endpoint tuple to a near-time procfs socket; this is explicitly not a trusted kernel socket
inode join and not proof that the owner caused the flow.
