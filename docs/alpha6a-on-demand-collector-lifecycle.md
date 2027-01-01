# Rescue 0.3-alpha6a — On-Demand Collector Lifecycle Hotfix

## Field finding

After an Alpha6 watch was stopped and finalized with `q` then `s`, the privileged
`rescue-collector` process remained alive and consumed approximately 15% CPU. Source
review identified intentional but inappropriate always-on behavior: the service started
CN_PROC/conntrack telemetry at boot and performed full process/socket `/proc`
reconciliation every 250 ms even when no watch existed.

This was not a leaked watch engine. The installed service had no watch-lifetime signal and
therefore could not distinguish an active detached watch from complete inactivity.

## Goal

Keep privileged telemetry continuous for the lifetime of every active watch, including
while detached, then remove the collector process and its CPU use after the final watch
stops. The next watch must reactivate the collector without sudo. Multiple authorized
watch engines and collector restart recovery must remain safe.

## Design

### Systemd socket activation

`rescue-collector.socket` owns `/run/rescue/collector.sock`. The kernel accepts/queues the
first `SOCK_SEQPACKET` connection and systemd starts `rescue-collector.service`. The
collector accepts exactly one inherited listener on fd 3 after validating:

- `LISTEN_PID` equals its own PID;
- `LISTEN_FDS` equals one;
- socket type is `SOCK_SEQPACKET`;
- the fd is listening;
- address family is Unix; and
- the bound pathname exactly equals the configured collector socket.

An inherited socket is never chmod/chowned/unlinked by the collector. Manual self-bound
operation remains available and retains the old ownership/unlink responsibilities.

### Protocol v11 watch lease

Message types 5/105 add a watch lease. The unprivileged watch engine:

1. connects to the normal collector socket;
2. verifies the collector peer UID is root;
3. sends type 5, sequence nonzero, payload `{}`;
4. requires type 105 with the same sequence and payload `{"status":"leased"}`; and
5. holds the connection until the watch engine exits.

The lease carries no command or authorization. The collector records peer credentials,
retains at most 64 leases, and closes a lease on EOF, hangup, error, unexpected input, or
peer death. A detached UI does not close the lease because the watch engine remains alive.
Stop/finalize exits the engine and closes it.

If the collector restarts, the old lease fd closes. Before the next ordinary transaction,
the client polls the lease, reconnects, reacquires a lease, and then continues the existing
collector-session/cursor resynchronization path.

### Idle exit

The packaged service uses `--idle-exit-ms 1000`. Every accepted request resets the idle
deadline. While any watch lease exists, the deadline is inactive and periodic `/proc/net`
reconciliation continues at the configured interval. With no watch lease:

- periodic network reconciliation is disabled;
- one-shot requests may still be served;
- after 1,000 ms without a lease/request, the collector exits with status zero; and
- `Restart=on-failure` does not restart it.

The socket unit remains active with no user-space collector process or CPU consumption.
The next connection causes a fresh collector session.

## Compatibility

This hotfix deliberately advances collector protocol v10 to v11. Both binaries must be
upgraded together. Snapshot v8, process-event v4, network-event v3, archive v1, baseline
v2, observation v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 are
unchanged. Alpha6 Finalized Investigation behavior is unchanged.

## Security properties

- No shell, fork, exec, external process, write/remediation path, private key, raw-memory
  access, sensor, or privileged capability is added.
- The systemd socket preserves root/rescue ownership and mode `0660` in a `0750` runtime
  directory.
- A rescue-group member can hold a bounded lease and keep normal collector telemetry
  active; rescue-group membership remains an administrative trust decision.
- Lease count is bounded to 64 and each lease is a single kernel socket fd.
- Unknown protocol types, malformed payloads, zero sequences, mismatched responses,
  unexpected lease data, and invalid activation descriptors fail closed.

## Required validation

- strict GCC and Clang builds with fatal warnings;
- all existing 24 unit suites, including lease message frame coverage;
- self-bound lease keeps collector alive beyond idle deadline;
- last lease close causes clean zero-status exit and owned-socket removal;
- systemd-style inherited listener survives collector exit;
- a connection queued while no collector exists is served by a fresh reactivated process;
- live collector restart reacquires the lease and preserves safe session resynchronization;
- persistent detach/resume proves the lease survives UI detachment;
- stop/finalize proves the final lease closes;
- all inherited archive/evidence/finalized-investigation gates remain green; and
- packaged systemd units pass `systemd-analyze verify`.
