#!/usr/bin/env python3
"""Fail closed when current Rescue documentation drifts from release/schema constants.

Historical release notes and validation-history files intentionally preserve the contracts that
were true when they were written. This check covers only current/normative documentation surfaces.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class ContractError(RuntimeError):
    pass


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def one(pattern: str, text: str, label: str, flags: int = 0) -> str:
    matches = re.findall(pattern, text, flags)
    if len(matches) != 1:
        raise ContractError(f"{label}: expected exactly one match, found {len(matches)}")
    value = matches[0]
    if isinstance(value, tuple):
        raise ContractError(f"{label}: internal checker pattern returned multiple groups")
    return value


def first_match(pattern: str, text: str, label: str, flags: int = 0) -> str:
    match = re.search(pattern, text, flags)
    if match is None:
        raise ContractError(f"{label}: expected a match")
    if match.lastindex != 1:
        raise ContractError(f"{label}: internal checker pattern must return exactly one group")
    return match.group(1)


def integer_constant(relative: str, name: str) -> int:
    text = read(relative)
    value = one(
        rf"\b{name}\s*=\s*(\d+)U?\s*;",
        text,
        f"{relative}:{name}",
    )
    return int(value)


def struct_schema(relative: str, struct_name: str) -> int:
    text = read(relative)
    block = one(
        rf"struct\s+{re.escape(struct_name)}\s*\{{(.*?)\n\}};",
        text,
        f"{relative}:{struct_name}",
        re.S,
    )
    value = one(
        r"\bschemaVersion\s*\{\s*(\d+)U?\s*\}",
        block,
        f"{relative}:{struct_name}.schemaVersion",
    )
    return int(value)


def contract_marker(text: str, label: str) -> str:
    return one(
        rf"^- {re.escape(label)}: \*\*([^*]+)\*\*$",
        text,
        f"docs/current-contract.md:{label}",
        re.M,
    ).strip()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ContractError(message)


def main() -> int:
    version = read("VERSION").strip()
    require(bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+[a-z]?", version)),
            f"VERSION has unexpected format: {version!r}")

    version_hpp = read("include/rescue/version.hpp")
    require(
        one(r'#define RESCUE_VERSION_STRING "([^"]+)"', version_hpp,
            "include/rescue/version.hpp version") == version,
        "VERSION and include/rescue/version.hpp disagree",
    )

    protocol = integer_constant("include/rescue/collector_protocol.hpp", "kCollectorProtocolVersion")
    snapshot = integer_constant("include/rescue/collector_protocol.hpp", "kCollectorSnapshotSchemaVersion")
    resource = integer_constant("include/rescue/resource_meter_inventory.hpp", "kResourceMeterInventorySchemaVersion")
    bnc = integer_constant("include/rescue/bounded_negative_claim.hpp", "kBoundedNegativeClaimEnvelopeSchemaVersion")
    effect = integer_constant("include/rescue/effect_obligation_ledger.hpp", "kEffectObligationLedgerSchemaVersion")
    assessment = integer_constant("include/rescue/assessment_validity.hpp", "kAssessmentValiditySchemaVersion")
    baseline = integer_constant("include/rescue/baseline.hpp", "kBaselineSchemaVersion")
    evidence = integer_constant("include/rescue/evidence.hpp", "kEvidenceSchemaVersion")
    evidence_index = integer_constant("include/rescue/evidence.hpp", "kEvidenceIndexSchemaVersion")
    archive = integer_constant("include/rescue/observation_archive.hpp", "kObservationArchiveSchemaVersion")
    process_record = struct_schema("include/rescue/process_events.hpp", "ProcessEventRecord")
    process_batch = struct_schema("include/rescue/process_events.hpp", "ProcessEventBatch")
    network_record = struct_schema("include/rescue/network_events.hpp", "NetworkEventRecord")
    network_batch = struct_schema("include/rescue/network_events.hpp", "NetworkEventBatch")
    require(process_record == process_batch, "process-event record/batch schemas disagree")
    require(network_record == network_batch, "network-event record/batch schemas disagree")

    expected_headings = {
        "README.md": f"# Rescue {version}",
        "ARCHITECTURE.md": f"# Rescue {version} architecture",
        "SECURITY.md": f"# Rescue {version} Security Notes",
        "BUILDING.md": f"# Building and validating Rescue {version}",
        "SAVEPOINT.md": f"# Rescue {version} SAVEPOINT",
    }
    for relative, expected in expected_headings.items():
        heading = read(relative).splitlines()[0]
        require(heading == expected, f"{relative} heading drift: expected {expected!r}, found {heading!r}")

    upgrading = read("UPGRADING.md")
    require(upgrading.splitlines()[0] == "# Upgrading Rescue",
            "UPGRADING.md must use a version-agnostic current heading")
    require("/etc/rescue/rescue.conf.defaults" in upgrading and
            "diff -u /etc/rescue/rescue.conf /etc/rescue/rescue.conf.defaults" in upgrading,
            "UPGRADING.md must explain preserved config and current-default comparison")

    changelog = read("CHANGELOG.md")
    first_release = first_match(r"^## ([^\n]+)$", changelog, "CHANGELOG first release", re.M)
    require(first_release.startswith(version + " —"),
            f"CHANGELOG current release is {first_release!r}, expected {version!r}")

    docs_index = read("docs/README.md")
    require(f"Current release: **Rescue {version}**" in docs_index,
            "docs/README.md current-release marker disagrees with VERSION")
    require("Historical documents retain their original version/schema statements" in docs_index,
            "docs/README.md must explain historical-marker preservation")

    current = read("docs/current-contract.md")
    markers = {
        "Release version": version,
        "Collector protocol": str(protocol),
        "Collector snapshot schema": str(snapshot),
        "Process-event schema": str(process_record),
        "Network-event schema": str(network_record),
        "Resource Meter schema": str(resource),
        "Bounded Negative Claim schema": str(bnc),
        "Effect Obligation Ledger schema": str(effect),
        "Assessment Validity schema": str(assessment),
        "Baseline schema": str(baseline),
        "Evidence schema": str(evidence),
        "Evidence-index schema": str(evidence_index),
        "Observation archive schema": str(archive),
    }
    for label, expected in markers.items():
        actual = contract_marker(current, label)
        require(actual == expected,
                f"docs/current-contract.md {label} drift: expected {expected}, found {actual}")

    protocol_doc = read("docs/collector-protocol.md")
    require(protocol_doc.splitlines()[0] == f"# Rescue collector protocol version {protocol}",
            "collector-protocol.md title disagrees with protocol constant")
    protocol_markers = {
        "Collector snapshot": snapshot,
        "Process-event batch/record": process_record,
        "Network-event batch/record": network_record,
        "Resource Meter": resource,
    }
    for label, expected in protocol_markers.items():
        found = one(
            rf"^- {re.escape(label)}: \*\*v(\d+)\*\*$",
            protocol_doc,
            f"collector-protocol.md {label}",
            re.M,
        )
        require(int(found) == expected,
                f"collector-protocol.md {label} expected v{expected}, found v{found}")

    print(
        "Documentation consistency passed: "
        f"Rescue {version}; protocol {protocol}; snapshot {snapshot}; "
        f"Resource Meter {resource}; BNC {bnc}; Effect Ledger {effect}; "
        f"Assessment Validity {assessment}."
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ContractError) as exc:
        print(f"documentation consistency FAILED: {exc}", file=sys.stderr)
        raise SystemExit(1)
