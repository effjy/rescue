# Rescue 0.3-alpha1b — Resume EINTR and full-terminal redraw hotfix

## Owner-reported field defect

The owner successfully built `0.3-alpha1a`, detached a persistent watch, and resumed
it. At reattachment the watch recorded false HIGH collector findings:

```text
Privileged collector unavailable: collector receive failed: Interrupted system call
Collector unavailable; using direct in-process fallback: collector receive failed: Interrupted system call
```

The collector recovered on the next cycle, but the failure and fallback were false.
The owner also reported visual corruption/glitches in the resumed ncurses dashboard.

## Root causes

1. Reattachment applies the new terminal dimensions to the watch PTY. A resulting
   `SIGWINCH` can interrupt a blocking collector `recvmsg(2)`. Collector transport
   treated every negative return as a real collector failure instead of retrying
   `errno == EINTR`.
2. While detached, the broker correctly drains and discards PTY output so the watch
   cannot block. A newly attached terminal therefore has not seen ncurses' original
   alternate-screen/color initialization. Incremental ncurses output alone is not a
   complete screen for that fresh terminal.
3. The broker also explicitly sent `SIGWINCH` after `TIOCSWINSZ`, although the tty
   resize operation already signals the foreground process group when dimensions
   change.

## Fix

`0.3-alpha1b`:

- retries collector packet `send(2)` and `recvmsg(2)` on `EINTR`;
- removes the duplicate explicit `SIGWINCH` delivery;
- sends a private Ctrl-L redraw request to the PTY after a client is accepted;
- handles Ctrl-L and ncurses `KEY_RESIZE` by re-entering ncurses program mode and
  forcing a complete redraw;
- keeps the existing session UUID, collector session, cursors, findings, archive,
  evidence, and correlation state unchanged.

No warning is disabled. The collector remains read-only, bounded, shell-free, and
external-process-free.

## Regression coverage

- A deterministic unit test interrupts a blocking collector receive with `SIGUSR1`
  and proves the frame is received intact without reporting failure.
- The persistent-watch integration requires a fresh alternate-screen entry and full
  screen clear on resume.
- A socket-backed collector integration detaches, resumes, repeatedly changes terminal
  dimensions, saves a report, finalizes, and confirms the archive contains no
  `Interrupted system call`, no false collector-unavailable finding, and no direct
  fallback.

## Compatibility

Collector protocol v9 (`RSC9`), snapshot v7, process-event v4, network-event v3,
archive v1, baseline v2, observation v1, evidence v3, watch descriptor v1, and local
watch transport v1 (`RWS1`) are unchanged. Both binaries must still be upgraded
together.
