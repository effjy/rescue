# Rescue 0.3-alpha3a — Detach input-boundary hardening

## Field trigger

Owner Watch 16 recorded a valid explicit detach followed by a short burst of repeated
`d`, `R`, and `c` actions after the resumed terminal client had already exited. The
archive and evidence remained valid, but queued terminal bytes were still interpreted
by the headless watch engine. A controlled Watch 20 with one clean `d` did not reproduce
the burst, proving the trigger is intermittent rather than disproving the boundary.

## Root cause

The same-user attachment client reads up to 4 KiB of raw terminal input and sends it as
one bounded RWS1 input packet. The broker writes the complete packet to the watch PTY.
If its first byte is `d`, ncurses returns that byte first, but later bytes from the same
packet may remain unread on the PTY after the engine has told the broker to close the
client. Alpha3 had no detached-state input gate, so those bytes could become headless
commands.

## Fix

Alpha3a makes detach a hard state boundary in the unprivileged engine:

- `detachUi()` becomes idempotent, marks the UI detached, and flushes pending terminal
  input before publishing the detach observation/control message;
- while detached, every key is ignored;
- only the broker's existing private Ctrl-L fresh-attachment marker re-enables input;
- the fresh marker also flushes stale typeahead before ncurses performs its complete
  resumed-terminal redraw.

The broker protocol and packet format are unchanged. No key is interpreted in the
privileged collector, and no new privilege or external process is introduced.

## Regression

The persistent-watch integration writes `dRccddR` plus Up/Down escape sequences in one
terminal write. After resume/finalization it requires exactly one detach observation,
zero clear-history observations, and exactly one operator report request—the deliberate
post-resume `R`. Existing detach/list/exact-ID resume, terminal-loss recovery, full
redraw, report, archive, collector, investigation, and finalization checks remain.

## Compatibility

Collector protocol v10 (`RSCA`), snapshot v8, process-event v4, network-event v3,
archive v1, baseline v2, observation v1, evidence v3, watch descriptor v1, and RWS1
transport v1 are unchanged. Both binaries are still installed and qualified together.
