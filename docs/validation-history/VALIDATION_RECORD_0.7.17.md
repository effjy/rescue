# Rescue 0.7.17 validation record — Collector Slow-Client / Request Availability Hardening

## Release state

- Parent: exact owner-approved/canonical/immutable Rescue0.7.16 tar.gz, 1,355,795 bytes, SHA-256 `7bbb1eb5982d35d116bea9c0bf14fa8867dc9505c07359d63883c951e0a400fc`.
- Candidate: Rescue0.7.17 — Collector Slow-Client / Request Availability Hardening.
- State at record freeze: reviewer-qualified frozen candidate; owner native-Ubuntu field approval pending.
- Exact0.7.16 remains the sole approved development parent until explicit owner approval of frozen0.7.17 bytes.

## Narrow scope

Runtime mutation is confined to `src/collector_protocol.cpp`. Accepted client sockets are nonblocking and represented as bounded request/response states in the existing single-process `poll()` loop. The former blocking server-side `receiveCollectorFrame()` / `sendCollectorFrame()` request path is removed from the main loop. No thread/fork model, protocol/schema, privilege, collector read authority, systemd sandbox, baseline/Evidence format, detector/scoring, report, installation, key-custody or remediation change is introduced.

The existing30,000ms client tolerance becomes an absolute ingress/egress deadline. Pending state is bounded at16 clients globally and4 clients per peer UID. Watch leases retain their independent64-lease contract.

## Confirmed pre-fix control

An exact0.7.16 `src/collector_protocol.cpp` control object and exact0.7.16 collector main object were compiled with the same unchanged common collector objects and production hardening flags used for0.7.17 qualification. Under `tests/integration_collector_availability.py`, one connected client sending no request bytes caused the second client's one-second Ping to time out. Control result: expected FAIL / starvation reproduced.

This control is validation-only and is not a release artifact.

## Focused post-fix availability qualification

Against a real0.7.17 collector:

- silent connected client + concurrent valid Ping: PASS;
- paused fragmented sender + concurrent valid Ping: PASS, followed by successful continued reassembly and ordinary invalid-payload response;
- snapshot client refusing to read + concurrent valid Ping: PASS while the multi-packet response remains unread/backpressured;
- repeated production regression:10/10 PASS; worst observed concurrent Ping latency about1.73ms in this reviewer environment;
- explicit absolute-deadline check: a totally silent client was dropped at30.002s and the collector then exited cleanly through its inherited idle lifecycle.

The non-reading-response regression deliberately waits until the unread snapshot response has actually begun without consuming it. This separates socket-send backpressure from snapshot-generation time and avoids falsely classifying instrumentation overhead as blocked I/O.

## Fresh strict build / semantic non-regression

Reviewer environment: GCC14.2.0. Native ncurses development metadata/headers and PipeWire development metadata are unavailable. An external validation-only ncurses compatibility header plus the installed `libncursesw.so.6`/`libtinfo.so.6` runtime libraries were used; PipeWire was explicitly forced to the existing fallback build profile. None of this validation plumbing is part of the candidate tree or release archives.

Fresh build from a cleaned candidate tree under `-Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror` and the0.7.16 mandatory production hardening contract: PASS after continuing the same build tree across runner execution ceilings. Incomplete compiler invocations receive zero PASS credit. One app link attempt failed only because the reviewer runtime split requires `libtinfo.so.6` explicitly with the validation-only ncurses runtime path; relinking the same completed objects with that external library path succeeded.

Final ELF hardening gate on the fresh binaries: PASS for `rescue` and `rescue-collector` (PIE, NX stack, GNU RELRO+BIND_NOW, no W+X LOAD, stack canary, applicable control-flow protection; FORTIFY evidence present in the main application and no artificial collector marker required).

Inherited C++ suite from the fresh strict build: **45/45 PASS**.

Focused/inherited integration gates from the fresh binaries:

- collector client availability: PASS;
- fragmented collector transport: PASS (~985KB across21 packets in observed runs);
- collector watch-lease idle exit/socket reactivation: PASS;
- baseline collector lease / short-idle lifecycle regression: PASS;
- collector protocol integration: PASS;
- Operational Doctor: PASS;
- collector restart/session resynchronization: PASS;
- persistent Watch detach/resume: PASS;
- periodic Evidence rotation/chain verification: PASS;
- pseudo-terminal/signed-baseline integration: PASS;
- systemd installation-integrity test: PASS;
- systemd upgrade integration: PASS;
- release-readiness integration: PASS;
- staged install/upgrade/uninstall coherence/config preservation: PASS.

Static/current-contract gates: documentation/schema consistency PASS; privileged-boundary audit PASS; collector sandbox static/unit contract and classifier self-test PASS.

## Focused sanitizer qualification

A fresh validation-only copy was used to build `rescue-collector` with AddressSanitizer+UndefinedBehaviorSanitizer, `-fno-omit-frame-pointer` and fatal warnings. The large `collector_protocol.cpp` compile required continuation across runner ceilings; incomplete attempts received zero PASS credit. The final focused sanitizer collector build completed successfully.

The first sanitizer availability invocation timed out with **no sanitizer diagnostic**. Measurement showed the legitimate large snapshot computation took about3.05s under instrumentation; after generation completed, concurrent Pings were immediately sub-millisecond while the client still refused to read. The regression was tightened to wait until response backpressure had actually begun before measuring competing-client latency.

After that test-only correction, focused ASan+UBSan collector availability: PASS (`silent≈1.86ms`, `fragmented≈1.35ms`, `nonreader≈0.50ms` in the observed run), with no ASan/UBSan findings.

A full-project sanitizer build is **not claimed**; this slice's runtime mutation is confined to the collector protocol and prior full-application sanitizer attempts are known to exceed this reviewer environment's compiler execution ceiling.

## Residual/nonclaims

- Valid expensive requests such as snapshot collection still perform their ordinary synchronous collection work.0.7.17 removes stalled socket I/O from the collector telemetry loop; it does not add CPU request-rate limiting, snapshot coalescing or asynchronous snapshot workers.
- Pending-client budgets bound descriptors/state but do not claim that a malicious authorized `rescue`-group principal can never create local resource pressure or denial of service by flooding valid work.
- The external review's same-UID signing-key custody boundary, root-install/build-tree trust boundary and GCC13.3 ignored-`symlink()` strict-test portability issue remain separate roadmap items and are not bundled into0.7.17.
- Protocol remains13; snapshot schema remains13; no privilege or evidence semantics change.

## Owner field gate

Owner native-Ubuntu qualification should build the exact frozen0.7.17 package under native development headers, run `make production-hardening-test`, run `make collector-availability-test`, and confirm ordinary installed collector/Watch/Doctor behavior remains healthy. For the specific repaired boundary, hold one authorized silent connection to the installed collector socket while a separate valid collector operation is attempted; the valid operation must complete promptly and the service must not enter a failed state. Then explicitly APPROVE exact0.7.17 or report DEFECT.

No0.7.18/later source mutation is authorized while this candidate is field-pending.
