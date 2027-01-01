# Rescue 0.3-beta1 — Stabilization Beta

## Purpose

Beta1 closes the 0.3 alpha feature-development phase and begins stabilization toward Rescue 1.0.
It is derived only from the exact owner-approved Rescue 0.3-alpha9 archive.

Beta1 intentionally adds no new sensor, correlation rule, scoring behavior, collector privilege,
remediation path, protocol version, or persistent schema. The runtime implementation inherited
from Alpha9 is preserved. The release changes version/release documentation and adds an explicit
beta stability-contract test that locks compatibility and critical service defaults.

## Frozen compatibility contract

The beta line starts with these versions fixed unless a later beta documents a necessary migration:

- collector protocol v11 (`RSCA`);
- collector snapshot v8;
- process-event schema v4;
- network-event schema v3;
- observation archive schema v1;
- baseline schema v2, with signed v1 still accepted;
- observation schema v1;
- Evidence schema v3, with v1/v2/v3 verification support;
- evidence-index schema v1;
- persistent watch descriptor v1; and
- RWS1 attachment transport v1.

The new `test-beta-stability-contract` suite also locks the established executable-memory defaults,
Evidence verification bounds, 50,000-record report-evidence rotation bound, systemd socket path and
mode, and the collector's 1,000 ms idle-exit lifecycle command.

## Stabilization policy

During Beta1 qualification:

- prioritize correctness, false-positive quality, crash/soak behavior, upgrade safety, and resource
  use over new capability;
- preserve raw evidence when presentation/correlation noise is refined;
- keep every loss, truncation, fallback, unavailable backend, and incomplete-proof state explicit;
- do not weaken tests, `-Werror`, sanitizer gates, protocol validation, package validation, or the
  privileged boundary to make a release pass; and
- fix field defects with a new immutable beta or hotfix suffix rather than replacing Beta1 bytes.

## Owner qualification goal

A successful Beta1 field qualification should include a busy multi-hour watch with normal desktop,
browser, development, network, persistence, and administrative activity; detach and exact-ID resume;
report generation; finalized archive/evidence verification; Finalized Investigation; upgrade/install
verification; and confirmation that the collector process exits at rest after finalization.

Beta1 does not claim that a clean watch proves the kernel, firmware, hardware, or preexisting host
state uncompromised.
