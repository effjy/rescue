# Rescue 0.7.4 field review — unapproved / failed gate

Exact frozen Rescue 0.7.4 was field-tested on 2026-08-20 and **not approved**. The persistence Bounded Negative Claim Envelope consumed stale `persistenceSurfaceCoverage_` state: normal Watch iterations did not refresh the ledger, and report generation evaluated BNC before the report-only persistence coverage refresh. The observed effect was fail-closed (`suspended`, never false admissible absence), but the persistence claim could not correctly earn admissible absence on a fully covered host.

Governance: exact 0.7.4 remains immutable historical evidence and is **never a development parent**. Rescue 0.7.4a is derived from exact approved 0.7.3 and re-applies the 0.7.4 BNC feature with only the persistence coverage freshness/report-order correction and regressions.
