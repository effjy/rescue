# Rescue 0.3-alpha8 — Correlation Noise Reduction

## Field basis

Watch 27 was a high-activity Alpha7 session with 36,144 contiguous archived observations.
The generic conntrack fan-out rule retained a Firefox case for ordinary browser activity and
incremented it repeatedly while the browser continued opening connections. The raw network
telemetry was useful; the standalone MEDIUM case was not.

Alpha8 changes only the unprivileged deterministic correlation layer. It does not remove or
rewrite network observations, collector events, archives, evidence, findings, scores, or
stronger correlation rules.

## Exact-identity fan-out

A generic kernel-network burst now requires:

- a conntrack `connection_opened` observation;
- PID plus nonempty `start_time_ticks`;
- at least three conntrack opens for that exact PID/start-time identity inside the configured
  correlation window; and
- at least three distinct nonempty remote endpoints.

History from a reused PID with a different start time is ignored. The resulting case ID is
`pid:<pid>:<start_ticks>:kernel-network-burst` and carries the signal
`exact-process-identity`.

## Episode coalescing

Once an exact-identity generic burst is active, additional matching connections inside the
same rolling correlation window update `lastSeen` and bounded evidence without incrementing
`occurrenceCount`. A new occurrence is counted only after the prior episode has been quiet
longer than the configured correlation window.

This changes presentation semantics only; every underlying network observation remains in
the live stream, full-session archive, and report/evidence path according to existing bounds.

## Narrow browser workload context

The standalone generic fan-out case is not created for a narrowly recognized packaged browser
executable under standard `/usr`, vendor `/opt`, or Snap browser roots. The recognized names
are Firefox/Firefox ESR, Chromium/Chrome, Brave, and Microsoft Edge variants.

This is not a trust allowlist. The rule deliberately fails closed for browser-looking
executables under `/tmp`, home directories, `/usr/local`, or other unrecognized roots.

Browser workload context never suppresses stronger independent rules. In particular:

- active exact-identity writable+executable or deleted executable-memory state plus network
  activity still creates the existing HIGH executable-memory/network incident; and
- an active suspicious-executable-path finding still creates the existing HIGH
  suspicious-executable/network incident.

## Compatibility

Collector protocol v11, snapshot v8, process v4, network v3, archive v1, baseline v2,
observation v1, Evidence v3, evidence-index v1, watch descriptor v1, and RWS1 v1 are unchanged.
No privileged behavior, sensor, score, finding, archive schema, evidence schema, or remediation
behavior changes.
