# Rescue 0.3-alpha1b — Persistent watch sessions and reattachable UI

## Problem

In Rescue 0.2, quitting or losing the ncurses process ended the monitor-owned watch state even though the privileged collector service continued. The collector did not own findings, incidents, report history, evidence state, or the full-session archive. Therefore a later UI could not truthfully resume the same 24-hour watch.

Alpha1b makes the unprivileged watch engine persistent and treats the terminal as a detachable local attachment.

## User contract

```bash
rescue --resume
```

Lists active resumable watches and their exact session UUID, start time, duration, attached state, record count, and archive path.

```bash
rescue --resume SESSION_ID
```

Attaches to that active watch. Finalized watches are not resumable.

While attached:

- `d` detaches and leaves the watch running;
- `R` creates a report without stopping;
- `q` opens an explicit detach/stop/cancel prompt;
- selecting stop uses the normal finalization path.

Alpha1b supports one active watch and one attached terminal per effective UID.

## Design choice

The existing `RescueApp` remains the authoritative watch engine. It runs on a private pseudo-terminal slave. A small unprivileged broker owns the PTY master and local control socket. This avoids serializing and reconstructing complex live state merely to detach a terminal.

The engine continues to own:

- collector session and event cursors;
- findings and incident lifecycle;
- correlation state;
- live and priority retention rings;
- evidence chain and report generation;
- observation sequence and full-session archive.

The broker owns only:

- local session discovery metadata;
- PTY forwarding;
- one terminal attachment;
- terminal-size propagation;
- clean detach notifications;
- broker/engine lifetime coordination.

## Runtime files

Preferred runtime directory:

```text
$XDG_RUNTIME_DIR/rescue/
```

Fallback:

```text
/tmp/rescue-UID/
```

Files:

```text
watch-SESSION_ID.json
watch-SESSION_ID.sock
```

Directory mode is `0700`; descriptor and socket modes are `0600`. The descriptor is atomically replaced and bounded to 64 KiB.

Descriptor schema v1 fields:

- format;
- schema version;
- Rescue version;
- watch session UUID;
- broker PID;
- engine PID;
- start timestamp;
- socket path;
- archive directory;
- attached state.

## Attachment transport

The local transport is `AF_UNIX` `SOCK_SEQPACKET` with protocol magic `RWS1`, version 1, and bounded 64-KiB payloads.

Packet classes:

- attach handshake;
- terminal input;
- terminal resize;
- terminal output;
- detached notification;
- stopped notification;
- protocol/error response.

The broker verifies the connecting effective UID with `SO_PEERCRED`. Oversized, truncated, malformed, or unexpected packets are rejected. Only one client may be attached.

## Lifecycle

### Start

1. Reject noninteractive normal starts after preserving existing startup-error semantics.
2. Secure the runtime directory.
3. Remove dead stale descriptors/sockets.
4. Refuse a second active watch for the same user.
5. Generate a UUIDv4 session ID.
6. Create the private listener, PTY, and control pipes.
7. Fork the detached broker.
8. Fork the unprivileged watch engine under the broker.
9. Publish the descriptor.
10. Attach the initiating terminal.

### Detach

1. Engine records a UI-detach observation.
2. Engine flushes archive state.
3. Engine tells broker to detach.
4. Broker marks descriptor detached before notifying the client.
5. Terminal settings are restored and the resume command is printed.
6. Engine continues unchanged.

### Resume

1. Bare `--resume` discovers live descriptors and removes stale dead ones.
2. Exact-ID resume validates the descriptor/socket and attached state.
3. Client connects and sends terminal dimensions.
4. Broker checks same UID and attaches the client.
5. PTY redraw resumes from the same engine state.

### Stop/finalize

1. User selects stop from the `q` prompt.
2. Existing application shutdown runs final scans and report/evidence/archive flushing.
3. Archive segment and manifest finalize normally.
4. Engine exits.
5. Broker sends stopped notification, closes the socket, and removes runtime metadata.
6. Subsequent resume is rejected; archive inspect/query/verify remain available.

## Explicit non-goals

Alpha1b does not implement:

- reboot persistence;
- watch-engine crash reconstruction;
- reopening finalized sessions;
- multiple simultaneous watches per user;
- remote or cross-user attachment;
- daemon privilege expansion;
- remediation;
- new telemetry sensors or protocol/schema changes to the collector.

## Validation requirements

- descriptor parser/UUID/control framing unit tests;
- private runtime modes;
- same watch UUID across detach/resume/report;
- detached-time activity retained;
- no archive sequence reset, gap, or duplication;
- Doctor active-watch discovery;
- report lifecycle binding;
- collector restart while architecture remains compatible;
- finalized archive verification;
- refusal after finalization;
- existing GCC/Clang/sanitizer, integration, soak, install, package, and privileged-boundary gates.
