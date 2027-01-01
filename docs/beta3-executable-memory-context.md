# Rescue 0.3-beta3 — Executable Memory Context

## Purpose

Beta3 improves the interpretation of writable+executable (W+X) mappings without suppressing them.
The field trigger was a real Beta2 watch containing two stable anonymous private W+X mappings:
4 KiB in root-running `networkd-dispatcher` and 64 KiB in user `mate-session`. Review confirmed
that the mappings were genuine W+X memory, not `/proc/<pid>/exe` permission artifacts. Both exact
processes also loaded libffi, making runtime callback/trampoline allocation plausible but not proven.

## Security rule

A non-JIT W+X mapping remains a MEDIUM hardening finding. Runtime context is evidence annotation,
never an allowlist, severity reduction, finding resolution, or proof of allocation origin.
Existing stronger correlation remains unchanged: active W+X plus network activity can still produce
the executable-memory/network HIGH case.

## Bounded runtime-trampoline context

Rescue records `plausible_not_proven` only when all of the following are true in one current bounded
memory-map snapshot:

- exact PID plus process start-time identity matches;
- mapping is anonymous, private, writable and executable;
- mapping size is greater than zero and no larger than 64 KiB;
- the same exact identity has an executable `libffi.so*` mapping; and
- the same identity has GLib/GObject/GIO/GI repository executable mappings or is a Python runtime.

The finding context records the process privilege class, libffi/GLib/Python signals, the hardening
effect (`w_x_weakened`), and whether the mapping was present in the previous complete comparable
scan. A context match is deliberately described as a plausible FFI trampoline candidate whose
origin is unproven.

## Fail-closed behavior

- A mapping larger than 64 KiB is not given trampoline context.
- Missing libffi is insufficient.
- A runtime/library match from a different PID/start identity is insufficient.
- Expected Firefox/V8 JIT policy remains separate and unchanged.
- Deleted mappings remain separate findings.
- No process-name allowlist is introduced.
- No raw process memory is read.

## Presentation

Reports use `confirmed W+X` terminology and show process UID/root context. The report explains that
W+X is a hardening condition rather than proof of compromise, and that libffi context is plausible
attribution only. Investigation presentation uses `confirmed-wx` / `non-jit-wx` wording instead of
implying that every non-JIT mapping has unknown provenance.

## Compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2, observation
v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 are unchanged. No persistent
schema migration is introduced.
