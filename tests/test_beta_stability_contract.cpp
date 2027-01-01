#include "rescue/assessment_validity.hpp"
#include "rescue/baseline.hpp"
#include "rescue/bounded_negative_claim.hpp"
#include "rescue/collector_protocol.hpp"
#include "rescue/coverage.hpp"
#include "rescue/evidence.hpp"
#include "rescue/executable_memory_provenance.hpp"
#include "rescue/effect_obligation_ledger.hpp"
#include "rescue/execution_provenance_epoch.hpp"
#include "rescue/memory_maps.hpp"
#include "rescue/network_events.hpp"
#include "rescue/observation_archive.hpp"
#include "rescue/process_events.hpp"
#include "rescue/resource_meter_inventory.hpp"
#include "rescue/socket_ownership.hpp"
#include "rescue/proof_capsule.hpp"
#include "rescue/temporal_graph.hpp"
#include "rescue/types.hpp"
#include "rescue/version.hpp"
#include "rescue/watch_session.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

std::string readFile(const std::string& path) {
    std::ifstream input(path);
    require(input.good(), "could not open " + path);
    std::ostringstream contents;
    contents << input.rdbuf();
    require(input.good() || input.eof(), "could not read " + path);
    return contents.str();
}

void requireContains(const std::string& value, const std::string& needle,
                     const std::string& label) {
    require(value.find(needle) != std::string::npos, label + " is missing: " + needle);
}

} // namespace

int main() {
    using namespace rescue;

    require(std::string(kVersion) == "0.7.18", "release version drifted");
    require(std::string(kDisplayVersion) == "Rescue 0.7.18", "display version drifted");
    std::string versionFile = readFile("VERSION");
    while (!versionFile.empty() && (versionFile.back() == '\n' || versionFile.back() == '\r'))
        versionFile.pop_back();
    require(versionFile == kVersion, "VERSION file and compiled version diverged");
    require(std::string(kDisplayVersion) == std::string(kProgramName) + " " + kVersion,
            "display/UI version diverged from compiled version");

    require(kCollectorProtocolVersion == 13U, "collector protocol v13 persistence-surface-coverage contract drifted");
    require(kExecutableMemoryProvenanceSchemaVersion == 1U,
            "Executable-Memory Provenance schema changed");
    require(std::string(kExecutableMemoryProvenanceModel) ==
                "executable-memory-provenance-continuity-v1",
            "Executable-Memory Provenance model drifted");
    require(std::string(kExecutionProvenanceEpochModel) ==
                "execution-provenance-epoch-v1",
            "Execution Provenance Epoch model drifted");
    require(std::string(kExactPrincipalProvenanceEpochInvariant) ==
                "exact-principal-provenance-epoch-v1",
            "Execution Provenance Epoch invariant drifted");
    require(kExecutionProvenanceEpochRelationCheckpointSchemaVersion == 1U,
            "Execution Provenance Epoch relation-checkpoint schema changed");
    require(std::string(kExecutionProvenanceEpochRelationCheckpointWitness) ==
                "execution-provenance-epoch-relation-checkpoint-v1",
            "Execution Provenance Epoch relation-checkpoint witness drifted");
    require(std::string(kSuspiciousExecutableMemoryPrincipalInvariant) ==
                "suspicious-executable-memory-principal-coherence-v1",
            "Executable-Memory Provenance invariant drifted");
    require(kBoundedNegativeClaimEnvelopeSchemaVersion == 1U,
            "Bounded Negative Claim Envelope schema changed");
    require(std::string(kBoundedNegativeClaimEnvelopeModel) ==
                "bounded-negative-claim-envelope-v1",
            "Bounded Negative Claim Envelope model drifted");
    require(std::string(kBoundedNegativeClaimInterpretation) ==
                "bounded-absence-evidence-not-host-cleanliness",
            "Bounded Negative Claim Envelope interpretation drifted");
    require(kAssessmentValiditySchemaVersion == 1U,
            "Assessment Validity schema changed");
    require(std::string(kAssessmentValidityModel) == "assessment-validity-v1",
            "Assessment Validity model drifted");
    require(std::string(kAssessmentValidityInterpretation) ==
                "triage-assessment-prerequisites-not-host-cleanliness",
            "Assessment Validity interpretation drifted");
    require(kEffectObligationLedgerSchemaVersion == 1U,
            "Effect Obligation Ledger schema changed");
    require(std::string(kEffectObligationLedgerModel) ==
                "effect-obligation-ledger-v1",
            "Effect Obligation Ledger model drifted");
    require(std::string(kEffectDebtInterpretation) ==
                "unexplainedness-not-malware-probability",
            "Effect Obligation Ledger debt interpretation drifted");
    require(std::string(kEffectObligationAuthorizationInterpretation) ==
                "observer-reconciliation-not-authorization-or-enforcement",
            "Effect Obligation Ledger authorization boundary drifted");
    require(kEffectObligationLedgerMaximumRecords == 4096U,
            "Effect Obligation Ledger public bound drifted");
    require(kCollectorSnapshotSchemaVersion == 13U, "collector snapshot schema constant changed");
    require(kResourceMeterInventorySchemaVersion == 4U, "RIVET meter inventory schema changed");
    require(std::string(kResourceMeterInventoryModel) == "rivet-stable-accounting-scope-delta-binding-v1",
            "RIVET meter inventory model drifted");
    require(std::string(kResourceMeterCoverageInterpretation) ==
                "meter-availability-delta-exact-cgroup-membership-and-stable-scope-binding-evidence-not-per-principal-resource-causality",
            "RIVET meter interpretation drifted");
    require(kResourceMeterSampleIntervalMs == 5000, "RIVET meter sample interval drifted");
    require(kResourceMeterMaximumPrincipalSets == 128U, "RIVET principal-set bound drifted");
    require(kResourceMeterMaximumPrincipalsPerSet == 512U, "RIVET principals-per-set bound drifted");
    require(CollectorSnapshot{}.schemaVersion == kCollectorSnapshotSchemaVersion,
            "collector snapshot default diverged from schema constant");
    require(ProcessEventRecord{}.schemaVersion == 4U, "process event schema changed");
    require(ProcessEventBatch{}.schemaVersion == 4U, "process batch schema changed");
    require(NetworkEventRecord{}.schemaVersion == 4U, "network event schema changed");
    require(NetworkEventBatch{}.schemaVersion == 4U, "network batch schema changed");
    require(kObservationArchiveSchemaVersion == 1U, "archive schema changed");
    require(kBaselineSchemaVersion == 2U, "baseline schema changed");
    require(kMinimumBaselineSchemaVersion == 1U, "minimum baseline schema changed");
    require(kObservationSchemaVersion == 1U, "observation schema changed");
    require(kEvidenceSchemaVersion == 3U, "Evidence schema changed");
    require(kMinimumEvidenceSchemaVersion == 1U, "minimum Evidence schema changed");
    require(kEvidenceIndexSchemaVersion == 1U, "evidence-index schema changed");
    require(kWatchSessionSchemaVersion == 1U, "watch descriptor schema changed");
    require(kWatchTransportVersion == 1U, "RWS1 transport version changed");
    require(kProofCapsuleSchemaVersionV1 == 1U, "historical Proof Capsule v1 support changed");
    require(kProofCapsuleSchemaVersionV2 == 2U, "historical Proof Capsule v2 support changed");
    require(kProofCapsuleSchemaVersion == 3U, "current Proof Capsule schema changed");
    require(kTemporalConsistencyGraphSchemaVersion == 1U,
            "Temporal Consistency Graph schema changed");
    require(kExecutableObjectSeamInvariantVersion == 1U,
            "Executable Object Seam invariant version changed");
    require(std::string(kTemporalConsistencyGraphModel) == "temporal-consistency-graph-v1",
            "Temporal Consistency Graph model identity changed");
    require(std::string(kExecutableObjectSeamInvariant) == "executable-object-seam-v1",
            "Executable Object Seam invariant identity changed");
    require(kProcessSocketOwnershipContinuitySchemaVersion == 1U,
            "Process / Socket Ownership Continuity schema changed");
    require(kExactSocketOwnerInvariantVersion == 1U,
            "Exact Socket Owner invariant version changed");
    require(std::string(kProcessSocketOwnershipContinuityModel) ==
                "process-socket-ownership-continuity-v1",
            "Process / Socket Ownership model identity changed");
    require(std::string(kExactSocketOwnerInvariant) == "exact-socket-owner-v1",
            "Exact Socket Owner invariant identity changed");

    const CoverageLimits coverageLimits;
    require(coverageLimits.maximumArchiveSegments == 4096U,
            "Coverage Ledger archive segment bound changed");
    require(coverageLimits.maximumArchiveRecords == 250000U,
            "Coverage Ledger archive record bound changed");
    require(coverageLimits.maximumArchiveLineBytes == 2U * 1024U * 1024U,
            "Coverage Ledger archive line bound changed");
    require(coverageLimits.maximumChallengeRecords == 4096U,
            "Active Coverage Challenge replay bound changed");

    const Options challengeDefaults;
    require(!challengeDefaults.coverageChallengesEnabled,
            "automatic Active Coverage Challenges must remain opt-in");
    require(challengeDefaults.coverageChallengeIntervalSeconds == 300 &&
                challengeDefaults.coverageChallengeJitterSeconds == 60 &&
                challengeDefaults.coverageChallengeLifetimeMs == 3500 &&
                challengeDefaults.coverageChallengeDeadlineMs == 8000 &&
                challengeDefaults.coverageChallengeMaxPerWatch == 24U,
            "Active Coverage Challenge defaults changed");

    const MemoryMapScanLimits memoryLimits;
    require(memoryLimits.maximumRecords == 16384U, "global memory-map default changed");
    require(memoryLimits.maximumRecordsPerProcess == 512U,
            "per-process memory-map default changed");

    const EvidenceVerificationLimits evidenceLimits;
    require(evidenceLimits.maximumFileBytes == 512U * 1024U * 1024U,
            "Evidence file verification bound changed");
    require(evidenceLimits.maximumLineBytes == 2U * 1024U * 1024U,
            "Evidence line verification bound changed");
    require(evidenceLimits.maximumRecords == 250000U,
            "Evidence record verification bound changed");
    require(kReportEvidenceSegmentRecords == 50000U,
            "report Evidence segment rotation bound changed");

    const auto service = readFile("packaging/systemd/rescue-collector.service");
    requireContains(service, "ExecStart=@BINDIR@/rescue-collector --idle-exit-ms 1000",
                    "collector service lifecycle contract");
    requireContains(service, "NoNewPrivileges=true", "collector service hardening");
    requireContains(service, "RestrictAddressFamilies=AF_UNIX AF_NETLINK",
                    "collector service address-family boundary");
    requireContains(service, "MemoryDenyWriteExecute=true", "collector service W^X hardening");

    const auto socket = readFile("packaging/systemd/rescue-collector.socket");
    requireContains(socket, "ListenSequentialPacket=/run/rescue/collector.sock",
                    "collector socket path");
    requireContains(socket, "SocketMode=0660", "collector socket mode");
    requireContains(socket, "SocketGroup=rescue", "collector socket group");
    requireContains(socket, "DirectoryMode=0750", "collector socket parent mode");
    requireContains(socket, "After=systemd-tmpfiles-setup.service",
                    "collector socket tmpfiles ordering");
    requireContains(socket, "RemoveOnStop=true", "collector socket cleanup");

    const auto tmpfiles = readFile("packaging/tmpfiles/rescue.conf");
    requireContains(tmpfiles, "d /run/rescue 0750 root rescue -",
                    "collector runtime directory ownership contract");

    const auto executableIdentityHeader = readFile("include/rescue/executable_identity.hpp");
    requireContains(executableIdentityHeader, "PathReplaced",
                    "executable identity path-replaced state contract");
    requireContains(executableIdentityHeader, "MappingConflict",
                    "executable identity mapping-conflict state contract");
    requireContains(executableIdentityHeader, "scanExecutableIdentityContinuity",
                    "executable identity bounded scan contract");
    const auto socketOwnershipHeader = readFile("include/rescue/socket_ownership.hpp");
    requireContains(socketOwnershipHeader, "IdentityConflict",
                    "Process / Socket Ownership identity-conflict state contract");
    requireContains(socketOwnershipHeader, "maximumOwnersPerSocket",
                    "Process / Socket Ownership owner bound contract");
    requireContains(socketOwnershipHeader, "buildProcessSocketOwnershipContinuity",
                    "Process / Socket Ownership bounded builder contract");
    const auto networkCollectorSource = readFile("src/collectors/network_collector.cpp");
    requireContains(networkCollectorSource, "after.startTimeTicks != before.startTimeTicks",
                    "stable socket-owner PID/start witness contract");
    const auto networkEventSource = readFile("src/network_events.cpp");
    requireContains(networkEventSource, "owner.startTimeTicks == 0U",
                    "network-event v4 exact owner identity rejection contract");

    const auto temporalGraphHeader = readFile("include/rescue/temporal_graph.hpp");
    requireContains(temporalGraphHeader, "ObjectDivergence",
                    "Temporal Consistency Graph object-divergence state contract");
    requireContains(temporalGraphHeader, "SeamBecameIndeterminate",
                    "Temporal Consistency Graph fail-closed transition contract");
    requireContains(temporalGraphHeader, "buildTemporalConsistencyGraph",
                    "Temporal Consistency Graph bounded builder contract");

    const auto helpSource = readFile("src/ui_help.cpp");
    requireContains(helpSource, "F  Run filesystem Active Coverage Challenge",
                    "manual F help discoverability contract");
    requireContains(helpSource, "tmpfs-file-lifecycle-v1",
                    "manual F help template identity contract");
    requireContains(helpSource, "K  Run process/network Active Coverage Challenge",
                    "manual K help discoverability contract");

    const auto trustPostureHeader = readFile("include/rescue/trust_posture.hpp");
    requireContains(trustPostureHeader, "Observed", "Trust Posture observed-state contract");
    requireContains(trustPostureHeader, "Degraded", "Trust Posture degraded-state contract");
    requireContains(trustPostureHeader, "Unavailable", "Trust Posture unavailable-state contract");
    requireContains(trustPostureHeader, "Unknown", "Trust Posture unknown-state contract");
    requireContains(trustPostureHeader, "SensorEpochPoint", "Sensor Epoch data contract");

    const auto effectLedgerHeader = readFile("include/rescue/effect_obligation_ledger.hpp");
    const auto effectLedgerApp = readFile("src/effect_obligation_ledger_app.cpp");
    requireContains(effectLedgerHeader, "unexplainedness-not-malware-probability",
                    "effect debt non-probability contract");
    requireContains(effectLedgerHeader, "observer-reconciliation-not-authorization-or-enforcement",
                    "effect obligation authorization boundary contract");
    requireContains(effectLedgerApp, "writer_identity_trusted=false",
                    "persistence writer attribution non-claim contract");
    requireContains(effectLedgerApp, "causal persistence writer attribution is not implemented",
                    "persistence causal writer non-claim contract");
    requireContains(effectLedgerApp, "malware_probability",
                    "effect obligation non-probability archive contract");
    requireContains(effectLedgerApp, "entity_guilt",
                    "effect obligation no-guilt archive contract");
    requireContains(effectLedgerApp, "authorization_state",
                    "effect obligation no-authorization archive contract");
    requireContains(effectLedgerApp, "automatic_enforcement",
                    "effect obligation no-enforcement archive contract");
    requireContains(effectLedgerApp, "kEffectObligationLedgerMaximumRecords",
                    "effect obligation bounded retention contract");

    const auto boundedNegativeHeader = readFile("include/rescue/bounded_negative_claim.hpp");
    const auto boundedNegativeSource = readFile("src/bounded_negative_claim_app.cpp");
    requireContains(boundedNegativeHeader, "negativeClaimAdmissible",
                    "bounded negative claim admissibility contract");
    requireContains(boundedNegativeHeader,
                    "transition-events-plus-current-positive-relations-not-unique-entities",
                    "bounded negative positive-evidence count interpretation must remain explicit");
    requireContains(boundedNegativeHeader, "positiveEvidenceCount",
                    "bounded negative claim positive-evidence contract");
    requireContains(boundedNegativeSource, "tmpfs-file-lifecycle-v1",
                    "persistence F challenge dependency contract");
    requireContains(boundedNegativeSource, "process-loopback-udp-v1",
                    "socket K challenge dependency contract");
    requireContains(boundedNegativeSource, "host_cleanliness_probability",
                    "bounded negative claim non-probability contract");
    requireContains(boundedNegativeSource, "processEventHealth_.available && processEventHealth_.subscribed",
                    "bounded negative claim process-event liveness contract");
    requireContains(boundedNegativeSource, "networkEventHealth_.available && networkEventHealth_.subscribed",
                    "bounded negative claim network-event liveness contract");

    const auto collectorLifecycleIntegration = readFile("tests/integration_collector_lifecycle.py");
    requireContains(collectorLifecycleIntegration, "PROTOCOL = 13",
                    "collector lifecycle active protocol fixture contract");

    const auto challengeHeader = readFile("include/rescue/coverage_challenge.hpp");
    const auto challengeSource = readFile("src/coverage_challenge.cpp");
    requireContains(challengeHeader, "TmpfsFileLifecycle",
                    "tmpfs filesystem challenge template enum contract");
    requireContains(challengeSource, "tmpfs-file-lifecycle-v1",
                    "tmpfs filesystem challenge template identity contract");
    requireContains(challengeSource, "/dev/shm",
                    "tmpfs filesystem challenge root contract");

    const auto makefile = readFile("Makefile");
    requireContains(makefile, "RUNDIR ?= /run/rescue", "runtime-directory install contract");
    requireContains(makefile, "RELEASE_VERSION :=", "installed version-coherence contract");
    requireContains(makefile, "disable --now rescue-collector.socket",
                    "live uninstall socket shutdown contract");
    requireContains(makefile, "stop rescue-collector.service",
                    "live uninstall service shutdown contract");
    requireContains(makefile, "daemon-reload", "live uninstall systemd reload contract");
    requireContains(makefile, "reset-failed rescue-collector.service",
                    "live uninstall failed-state cleanup contract");
    requireContains(makefile, "integration_release_readiness.py",
                    "beta2 release-readiness integration contract");
    requireContains(makefile, "test-coverage-challenge",
                    "Active Coverage Challenge unit contract");
    requireContains(makefile, "integration_coverage_challenge.py",
                    "Active Coverage Challenge live integration contract");
    requireContains(makefile, "integration_coverage_calibration.py",
                    "filesystem challenge calibration integration contract");
    requireContains(makefile, "VALIDATION_RECORD_0.5.6.md",
                    "single current validation-record package contract");
    requireContains(makefile, "Mandatory Rescue $(RELEASE_VERSION) validation passed.",
                    "current release-check completion banner contract");
    requireContains(makefile, "docs/validation-history",
                    "historical validation-record package contract");
    requireContains(makefile, "test-proof-capsule",
                    "Proof Capsule unit contract");
    requireContains(makefile, "integration_proof_capsule.py",
                    "Proof Capsule CLI integration contract");
    requireContains(makefile, "test-trust-posture",
                    "Trust Posture unit contract");
    requireContains(makefile, "integration_trust_posture.py",
                    "Trust Posture/Sensor Epoch CLI integration contract");
    requireContains(makefile, "test-effect-obligation-ledger",
                    "Effect Obligation Ledger unit contract");
    requireContains(makefile, "integration_effect_obligation_ledger.py",
                    "Effect Obligation Ledger live integration contract");
    requireContains(makefile, "integration_unexpected_listener_obligation.py",
                    "Unexpected Listener Explanation Obligation live integration contract");
    requireContains(makefile, "VALIDATION_RECORD_0.7.18.md",
                    "0.7.18 current validation-record package contract");
    requireContains(makefile, "PRODUCTION_CPPFLAGS := -D_FORTIFY_SOURCE=3",
                    "0.7.16 production FORTIFY contract");
    requireContains(makefile, "-fstack-protector-strong -fPIE",
                    "0.7.16 production compiler hardening contract");
    requireContains(makefile, "override CXXFLAGS += $(PRODUCTION_CXXFLAGS)",
                    "0.7.16 mandatory hardening survives command-line CXXFLAGS overrides");
    requireContains(makefile, "override CPPFLAGS += $(PRODUCTION_CPPFLAGS)",
                    "0.7.16 mandatory FORTIFY survives command-line CPPFLAGS overrides");
    requireContains(makefile, "-Wl,-z,relro,-z,now -Wl,-z,noexecstack",
                    "0.7.16 production linker hardening contract");
    requireContains(makefile, "production-hardening-test",
                    "0.7.16 final-ELF hardening gate");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.14.md",
                    "0.7.14 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/FIELD_REVIEW_0.7.14.md",
                    "0.7.14 owner field-review package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.13.md",
                    "0.7.13 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/FIELD_REVIEW_0.7.13.md",
                    "0.7.13 owner field-review package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.12a.md",
                    "0.7.12a historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/FIELD_REVIEW_0.7.12a.md",
                    "0.7.12a owner field-review package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.11.md",
                    "0.7.11 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.10.md",
                    "0.7.10 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/FIELD_REVIEW_0.7.10.md",
                    "0.7.10 owner field-review package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.9.md",
                    "0.7.9 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.8.md",
                    "0.7.8 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/FIELD_REVIEW_0.7.8.md",
                    "0.7.8 owner field-review package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.7.md",
                    "0.7.7 historical validation-record package contract");
    requireContains(makefile, "docs/validation-history/VALIDATION_RECORD_0.7.7a.md",
                    "0.7.7a failed validation-record package contract");
    requireContains(makefile, "docs/0.7.7-unexpected-listener-explanation-obligation.md",
                    "0.7.7 listener design-note package contract");
    requireContains(makefile, "docs/0.7.8-unexpected-kernel-module-explanation-obligation.md",
                    "0.7.8 kernel-module obligation design-note package contract");
    requireContains(makefile, "unexpected-kernel-module-integration-test",
                    "0.7.8 unexpected-kernel-module integration target");
    requireContains(makefile, "docs/0.7.12-assessment-validity.md",
                    "0.7.12 Assessment Validity design-note package contract");
    requireContains(makefile, "docs/0.7.12a-baseline-symmetry-default-workflow.md",
                    "0.7.12a baseline symmetry/default-workflow design-note package contract");
    requireContains(makefile, "docs/0.7.13-descriptor-bound-file-fingerprinting.md",
                    "0.7.13 descriptor-bound fingerprint design-note package contract");
    requireContains(makefile, "docs/0.7.14-documentation-schema-consistency.md",
                    "0.7.14 documentation consistency design-note package contract");
    requireContains(makefile, "docs/0.7.15-descriptor-bound-symlink-inspection.md",
                    "0.7.15 descriptor-bound symlink design-note package contract");
    requireContains(makefile, "docs/0.7.17-collector-client-availability.md",
                    "0.7.17 collector client-availability design-note package contract");
    requireContains(makefile, "integration_collector_availability.py",
                    "0.7.17 collector client-availability regression contract");
    requireContains(makefile, "docs/0.7.18-configuration-upgrade-consistency.md",
                    "0.7.18 configuration-upgrade consistency design-note package contract");
    requireContains(makefile, "tests/check_config_consistency.py",
                    "0.7.18 default-config consistency checker package contract");
    requireContains(makefile, "configuration-consistency-test",
                    "0.7.18 default-config consistency Makefile gate");
    requireContains(makefile, "rescue.conf.defaults",
                    "0.7.18 installed current-default sidecar contract");
    requireContains(makefile, "docs/0.7.16-production-binary-hardening.md",
                    "0.7.16 production binary hardening design-note package contract");
    requireContains(makefile, "tests/check_elf_hardening.py",
                    "0.7.16 deterministic ELF checker package contract");
    requireContains(makefile, "docs/0.7.15a-baseline-collector-lifecycle-hotfix.md",
                    "0.7.15a baseline collector lifecycle design-note package contract");
    requireContains(makefile, "docs/current-contract.md",
                    "current release/schema contract package contract");
    requireContains(makefile, "tests/check_documentation_consistency.py",
                    "documentation consistency checker package contract");
    requireContains(makefile, "documentation-consistency-test",
                    "documentation consistency Makefile gate");
    requireContains(makefile, "check: documentation-consistency-test",
                    "documentation consistency ordinary-check wiring");
    requireContains(makefile, "package-check: documentation-consistency-test",
                    "documentation consistency package/release wiring");
    requireContains(makefile, "test-file-fingerprint",
                    "descriptor-bound file/symlink fingerprint unit contract");
    requireContains(makefile, "test-assessment-validity",
                    "0.7.12a assessment-validity unit contract");
    requireContains(makefile, "test-baseline-capture",
                    "0.7.12a baseline collector-capture unit contract");
    requireContains(makefile, "include/rescue/operator_defaults.hpp",
                    "0.7.12a default operator path contract");
    requireContains(makefile, "docs/0.7.11-quiet-build-progress-ux.md",
                    "0.7.11 quiet build progress design-note package contract");
    requireContains(makefile, "integration_build_progress.py",
                    "0.7.11 quiet build progress integration contract");
    requireContains(makefile, "ifeq ($(V),2)",
                    "0.7.11 V=2 verbose build contract");
    requireContains(makefile, "docs/0.7.10-report-priority-ordering.md",
                    "0.7.10 report priority ordering design-note package contract");
    requireContains(makefile, "docs/0.7.9-critical-file-integrity-explanation-obligation.md",
                    "0.7.9 critical-file obligation design-note package contract");
    requireContains(makefile, "critical-file-integrity-integration-test",
                    "0.7.9 critical-file integration target");
    requireContains(makefile, "integration_critical_file_integrity_obligation.py",
                    "0.7.9 critical-file live integration contract");
    requireContains(makefile, "include/rescue/observation_health.hpp",
                    "0.7.8 inherited observation-health helper package contract");
    requireContains(makefile, "test-executable-identity",
                    "Executable Identity Continuity unit contract");
    requireContains(makefile, "test-ui-help",
                    "live help unit contract");
    requireContains(makefile, "test-temporal-graph",
                    "Temporal Consistency Graph unit contract");
    requireContains(makefile, "./$(SOCKET_OWNERSHIP_TEST)",
                    "Process / Socket Ownership suite execution contract");
    requireContains(makefile, "./$(EXECUTABLE_MEMORY_PROVENANCE_TEST)",
                    "Executable-Memory Provenance suite execution contract");
    requireContains(makefile, "./$(EXECUTION_PROVENANCE_EPOCH_TEST)",
                    "Execution Provenance Epoch suite execution contract");
    requireContains(makefile, "docs/0.4.5-executable-identity-continuity.md",
                    "0.4.5 historical design-note package contract");
    requireContains(makefile, "docs/0.5-temporal-consistency-graph.md",
                    "0.5 Temporal Consistency Graph design-note package contract");
    requireContains(makefile, "docs/0.5.2-process-socket-ownership-continuity.md",
                    "0.5.2 Process / Socket Ownership design-note package contract");
    requireContains(makefile, "docs/0.5.3-executable-memory-provenance-continuity.md",
                    "0.5.3 Executable-Memory Provenance historical design-note package contract");
    requireContains(makefile, "docs/0.5.4-execution-provenance-epoch.md",
                    "0.5.4 Execution Provenance Epoch design-note package contract");
    requireContains(makefile, "docs/0.5.5-sensor-to-principal-continuity.md",
                    "0.5.5 inherited Sensor-to-Principal design-note package contract");
    requireContains(makefile, "docs/0.5.5c-epoch-local-memory-coverage-hotfix.md",
                    "0.5.5c epoch local-memory-coverage hotfix package contract");
    requireContains(makefile, "docs/0.5.6-evidence-integrity-edge-case-hardening.md",
                    "0.5.6 evidence-integrity edge-case hardening package contract");
    requireContains(makefile, "src/pipewire_sensor_observer.cpp",
                    "0.5.5 native PipeWire observer package contract");

    std::cout << "Release stability contract tests passed.\n";
    const std::string meterSource = readFile("src/resource_meter_inventory.cpp");
    requireContains(meterSource, "TASKSTATS_CMD_GET", "RIVET taskstats direct interface");
    requireContains(meterSource, "RTM_GETLINK", "RIVET rtnetlink direct interface");
    requireContains(meterSource, "/pressure/", "RIVET PSI direct file interface");
    require(meterSource.find("system(") == std::string::npos, "RIVET collector must not shell via system()");
    require(meterSource.find("popen(") == std::string::npos, "RIVET collector must not shell via popen()");
    require(meterSource.find("fork(") == std::string::npos, "RIVET collector must not fork");
    for (const char* execCall : {"execl(", "execlp(", "execle(", "execv(", "execvp(", "execve(", "fexecve("}) {
        require(meterSource.find(execCall) == std::string::npos,
                "RIVET collector must not exec external processes");
    }

    return 0;
}
