# Beta1 stability, collector sessions, and upgrade safety

## Goals

Beta1 freezes the Alpha9 sensor architecture and improves operational reliability rather than adding a new broad telemetry source.

## Collector session identity

A UUID is generated with OpenSSL `RAND_bytes` at each collector boot. Startup fails rather than operating without a session identity. The UUID, start timestamp, uptime, request count, and response failure count are returned in every snapshot.

The monitor treats a UUID transition as a restart, resets event cursors, and obtains a synchronized snapshot. A dedicated integration test restarts the collector during a live ncurses run and verifies the report records the transition and restart count.

## Doctor preflight

`rescue doctor` performs read-only checks for configuration, directories, evidence key, baseline signature/host binding, peer credentials, protocol/snapshot compatibility, session health, and process event loss. Required collector failure exits 3; optional degraded coverage exits 2.

## Incident lifecycle

Cases are not erased when inactive. They transition to resolved after supporting findings remain inactive for `correlation.resolve_seconds`, preserving evidence and history. Repeated matching evidence reopens the case and increments occurrences.

## Soak gate

`make soak-test` holds a collector-backed monitor open, exercises repeated requests, writes a report, and requires zero client request failures, zero server response failures, no collector restart, and a clean exit. `RESCUE_SOAK_SECONDS` can extend the test locally.

This bounded fixture is not a substitute for owner-operated overnight testing across real hosts; that remains a beta qualification activity.
