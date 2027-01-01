# Rescue current release and schema contract

This file is a machine-checked **current-release** summary. Historical documents retain their original version/schema statements and are not rewritten to match the current release.

- Release version: **0.7.18**
- Collector protocol: **13**
- Collector snapshot schema: **13**
- Process-event schema: **4**
- Network-event schema: **4**
- Resource Meter schema: **4**
- Bounded Negative Claim schema: **1**
- Effect Obligation Ledger schema: **1**
- Assessment Validity schema: **1**
- Baseline schema: **2**
- Evidence schema: **3**
- Evidence-index schema: **1**
- Observation archive schema: **1**

`tests/check_documentation_consistency.py` derives the expected values from `VERSION` and the C++ headers, then verifies this file plus the other current/normative documentation surfaces. The Makefile runs that checker in ordinary `make check`, `package-check` and `release-check` paths.
