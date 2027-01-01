# Validation Record — Rescue 0.2-alpha8

## Lineage

Alpha8 was created only from the owner-approved `rescue-0.2-alpha7.zip`. The unrelated alpha6a branch was not used.

## Normal fatal-warning validation

Passed on 2026-08-01:

- default C++17 build with `-Werror`;
- privileged-boundary audit;
- all 15 unit suites;
- pseudo-terminal keyboard, signed-baseline, HTML report, and signed report-evidence workflow;
- periodic evidence export/rotation with ordered multi-segment verification and reordered-chain rejection;
- signed baseline diff plus unsigned reviewed-update candidate/diff workflow;
- collector protocol-v5 daemon/client integration;
- fragmented large-snapshot integration (approximately 919 KiB across 19 packets);
- help and default-configuration smoke checks.

The 15 unit suites cover parsers, observations, configuration, options, baselines, protocol framing, process events, network attribution, persistence, network/conntrack events, evidence, correlation, correlation replay, baseline diff, and recursive inotify behavior.

## Sanitizer validation

AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer passed for:

- both binaries;
- all 15 unit suites;
- pseudo-terminal/report integration;
- periodic evidence rotation integration;
- baseline review/update integration;
- collector daemon/client integration;
- fragmented large-snapshot integration.

The first monolithic `make sanitize` invocation reached the validation runner's 10-minute command ceiling while still compiling. It produced no compiler or sanitizer diagnostic. The same sanitizer build was continued incrementally, after which every unit and integration gate above was run separately and passed.

## Installation and packaging checks

Passed:

- staged `make install` with expected binary, configuration, and systemd unit modes/locations;
- package/document/version presence checks;
- release tree contains no private keys, reports, temporary baselines, ncurses compatibility declarations, binaries, objects, or sanitizer logs after `make clean`;
- internal SHA-256 manifest verification;
- ZIP/tar.gz file-list equality;
- root-level `SAVEPOINT.md` in both archives;
- exact delivered ZIP extraction, internal checksum verification, fatal-warning rebuild, and complete `make check`;
- external archive SHA-256 verification.

## Environment note

The validation container did not provide the ncurses development header. For internal compile/testing only, temporary declarations outside the source tree were supplied through `CPPFLAGS`, while the binaries linked and ran against the real ncurses runtime libraries. Those declarations are not present in the release. A normal Ubuntu/Debian build uses `libncurses-dev` as documented.

## Security statement

This validation supports build and regression confidence; it is not a claim that Rescue can prove a running kernel or host is uncompromised. Same-host telemetry and signing remain subject to the threat model documented in `SECURITY.md` and `SAVEPOINT.md`.
