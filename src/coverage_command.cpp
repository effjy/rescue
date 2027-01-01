#include "rescue/coverage_command.hpp"

#include "rescue/coverage.hpp"
#include "rescue/proof_capsule.hpp"
#include "rescue/trust_posture.hpp"

#include <algorithm>
#include <iostream>
#include <string>

namespace rescue {
namespace {

int printCoverage(const ParseResult& parsed) {
    const CoverageLedger ledger = buildCoverageLedger(parsed.coverage.inputPath);
    if (!ledger.valid) {
        std::cerr << "Coverage Ledger failed:\n";
        for (const auto& error : ledger.errors) std::cerr << "  - " << error << '\n';
        return 2;
    }
    std::cout << "Coverage Ledger v1\n"
              << "Archive: " << parsed.coverage.inputPath << '\n'
              << "Archive verification: VERIFIED finalized schema-v1 archive\n"
              << "Rescue producer: " << ledger.archive.rescueVersion << '\n'
              << "Verified observations: " << ledger.archive.records << '\n'
              << "Sequence range: " << ledger.archive.firstSequence << '-'
              << ledger.archive.lastSequence << "\n\n";
    for (const auto& interval : ledger.intervals) {
        std::cout << interval.domain << ' ' << interval.firstSequence << '-'
                  << interval.lastSequence << ' ' << coverageStateName(interval.state)
                  << " — " << interval.reason << '\n';
    }
    if (ledger.challengeCalibration.issued > 0U ||
        ledger.challengeCalibration.completed > 0U ||
        ledger.challengeCalibration.unresolved > 0U) {
        const auto& calibration = ledger.challengeCalibration;
        std::cout << "\nActive Coverage Challenges:\n"
                  << "  issued=" << calibration.issued
                  << " completed=" << calibration.completed
                  << " success=" << calibration.successful
                  << " partial=" << calibration.partial
                  << " missed=" << calibration.missed
                  << " generator-error=" << calibration.generatorErrors
                  << " aborted=" << calibration.aborted
                  << " unresolved=" << calibration.unresolved << '\n';
        if (calibration.processLatencyAvailable) {
            std::cout << "  process latency median/MAD: "
                      << calibration.processMedianMilliseconds << '/'
                      << calibration.processMadMilliseconds << " ms\n";
        }
        if (calibration.networkLatencyAvailable) {
            std::cout << "  network latency median/MAD: "
                      << calibration.networkMedianMilliseconds << '/'
                      << calibration.networkMadMilliseconds << " ms\n";
        }
        if (calibration.filesystemLatencyAvailable) {
            std::cout << "  filesystem-watch latency median/MAD: "
                      << calibration.filesystemMedianMilliseconds << '/'
                      << calibration.filesystemMadMilliseconds << " ms\n";
        }
        if (!calibration.byTemplate.empty()) {
            std::cout << "  per-template robust calibration:\n";
            const auto printPath = [](const char* path,
                                      const CoverageLatencyCalibration& value) {
                if (!value.latencyAvailable) return;
                std::cout << "    " << path << " samples=" << value.samples
                          << " rejected=" << value.rejectedSamples
                          << " median/MAD=" << value.medianMilliseconds << '/'
                          << value.madMilliseconds << " ms";
                if (value.graceAvailable) {
                    std::cout << " calibrated-grace=" << value.graceMilliseconds << " ms";
                } else {
                    std::cout << " calibrated-grace=collecting (minimum 3 clean samples)";
                }
                std::cout << '\n';
            };
            for (const auto& value : calibration.byTemplate) {
                std::cout << "    template=" << value.templateName
                          << " issued=" << value.issued
                          << " completed=" << value.completed
                          << " success=" << value.successful
                          << " missed=" << value.missed
                          << " generator-error=" << value.generatorErrors
                          << " unresolved=" << value.unresolved << '\n';
                printPath("process", value.process);
                printPath("network", value.network);
                printPath("filesystem-watch", value.filesystem);
            }
        }
        constexpr std::size_t maximumDisplayed = 16U;
        const std::size_t displayCount = std::min(maximumDisplayed, ledger.challenges.size());
        for (std::size_t index = 0U; index < displayCount; ++index) {
            const auto& challenge = ledger.challenges[index];
            std::cout << "  " << challenge.challengeId << ' '
                      << challenge.issuedSequence << '-' << challenge.resultSequence
                      << ' ' << challenge.status
                      << " process="
                      << (challenge.processGenerated
                              ? (challenge.processObserved ? "observed" : "missed")
                              : "not-generated")
                      << " network="
                      << (challenge.networkGenerated
                              ? (challenge.networkObserved ? "observed" : "missed")
                              : "not-generated")
                      << " filesystem="
                      << (challenge.filesystemGenerated
                              ? (challenge.filesystemObserved ? "observed" : "missed")
                              : "not-generated")
                      << " cleanup=" << challenge.cleanupResult << '\n';
        }
        if (ledger.challenges.size() > displayCount) {
            std::cout << "  ... " << (ledger.challenges.size() - displayCount)
                      << " additional challenge result(s) omitted from display\n";
        }
    }
    if (!ledger.notes.empty()) {
        std::cout << "\nNotes:\n";
        for (const auto& note : ledger.notes) std::cout << "  - " << note << '\n';
    }
    return 0;
}

int printTrustPosture(const ParseResult& parsed) {
    const TrustPostureReport report = buildTrustPostureReport(parsed.coverage.inputPath);
    if (!report.valid) {
        std::cerr << "Trust Posture / Sensor Epoch failed:\n";
        for (const auto& error : report.errors) std::cerr << "  - " << error << '\n';
        return 2;
    }
    std::cout << "Trust Posture / Sensor Epoch v1\n"
              << "Archive: " << parsed.coverage.inputPath << '\n'
              << "Archive producer: " << report.archive.rescueVersion << '\n'
              << "Recorded posture snapshot: " << (report.recordedSnapshot ? "yes" : "no") << '\n';
    if (!report.bootId.empty()) std::cout << "Boot ID: " << report.bootId << '\n';
    std::cout << "\nSensor Epoch:\n";
    for (const auto& epoch : report.sensorEpochs) {
        std::cout << "  " << epoch.sequence << " " << epoch.id << " — " << epoch.detail << '\n';
    }
    if (!report.collectorEpochs.empty()) {
        std::cout << "\nCollector epochs:\n";
        for (const auto& epoch : report.collectorEpochs) {
            std::cout << "  seq=" << epoch.firstSequence << " session=" << epoch.sessionId
                      << " started_unix_ms=" << epoch.startedUnixMs
                      << " state=" << epoch.state << '\n';
        }
    }
    std::cout << "\nTrust Posture facts:\n";
    for (const auto& fact : report.facts) {
        std::cout << "  " << fact.id << " [" << trustFactStateName(fact.state) << "]";
        if (!fact.value.empty()) std::cout << " value=" << fact.value;
        if (!fact.source.empty()) std::cout << " source=" << fact.source;
        std::cout << '\n';
        if (!fact.detail.empty()) std::cout << "    " << fact.detail << '\n';
    }
    if (!report.notes.empty()) {
        std::cout << "\nNotes:\n";
        for (const auto& note : report.notes) std::cout << "  - " << note << '\n';
    }
    std::cout << "\nTrust posture is observable context, not a claim that the kernel or detector is an absolute root of trust.\n";
    return 0;
}

int printNoNetworkProof(const ParseResult& parsed) {
    NoNetworkClaim claim;
    claim.pid = parsed.provable.pid;
    claim.startTimeTicks = parsed.provable.startTimeTicks;
    claim.firstSequence = parsed.provable.minimumSequence;
    claim.lastSequence = parsed.provable.maximumSequence;
    const ProvableAnswer answer = proveNoNetworkActivity(parsed.provable.inputPath, claim);
    if (!answer.valid) {
        std::cerr << "Provable Answer failed before evaluation:\n";
        for (const auto& blocker : answer.blockers) std::cerr << "  - " << blocker << '\n';
        return 2;
    }
    std::cout << "Provable Answer: " << provableAnswerStatusName(answer.status) << '\n'
              << "Claim: " << answer.claim << '\n'
              << "Evaluated sequence range: " << answer.firstSequence << '-'
              << answer.lastSequence << '\n';
    if (!answer.evidenceSequences.empty()) {
        std::cout << "Contradicting evidence sequence(s):";
        for (const auto sequence : answer.evidenceSequences) std::cout << ' ' << sequence;
        std::cout << '\n';
    }
    if (!answer.dependencies.empty()) {
        std::cout << "Claim dependency graph:\n";
        for (const auto& dependency : answer.dependencies) {
            std::cout << "  claim -> " << dependency.id << " ["
                      << claimDependencyStateName(dependency.state) << "] "
                      << dependency.firstSequence << '-' << dependency.lastSequence
                      << " — " << dependency.summary << '\n';
            if (!dependency.evidenceSequences.empty()) {
                std::cout << "    evidence:";
                for (const auto sequence : dependency.evidenceSequences) std::cout << ' ' << sequence;
                std::cout << '\n';
            }
        }
    }
    if (answer.blockers.empty()) {
        std::cout << "Blocking dependencies: none\n";
    } else {
        std::cout << "Blocking dependencies:\n";
        for (const auto& blocker : answer.blockers) std::cout << "  - " << blocker << '\n';
    }
    if (!answer.notes.empty()) {
        std::cout << "Notes:\n";
        for (const auto& note : answer.notes) std::cout << "  - " << note << '\n';
    }
    if (!parsed.provable.capsulePath.empty()) {
        const auto capsule = writeNoNetworkProofCapsule(
            parsed.provable.inputPath, claim, parsed.provable.capsulePath, parsed.provable.force,
            parsed.provable.evidenceIndexPath, parsed.provable.evidencePublicKeyPath);
        if (!capsule.ok) {
            std::cerr << "Proof Capsule export failed: " << capsule.error << '\n';
            return 2;
        }
        std::cout << "Proof Capsule: " << capsule.path << '\n'
                  << "Proof Capsule payload SHA-256: " << capsule.payloadSha256 << '\n';
    }
    return 0;
}

int verifyCapsule(const ParseResult& parsed) {
    ProofCapsuleVerificationResult result;
    if (!verifyProofCapsule(parsed.proof.inputPath, parsed.proof.archiveDirectory, result,
                            parsed.proof.evidenceIndexPath, parsed.proof.evidencePublicKeyPath)) {
        std::cerr << "Proof Capsule verification failed: " << result.error << '\n';
        return 2;
    }
    std::cout << result.summary << '\n'
              << "Proof Capsule schema: " << result.schemaVersion << '\n'
              << "Trust Posture / Sensor Epoch context: "
              << (result.trustContextPresent ? "present" : "not present (historical v1)") << '\n'
              << "Principal provenance epoch context: "
              << (result.provenanceEpochContextPresent ? "present"
                                                       : "not present (historical v1/v2)") << '\n'
              << "Claim result: " << result.result << '\n'
              << "Payload SHA-256: " << result.payloadSha256 << '\n';
    if (result.provenanceEpochContextPresent) {
        if (result.provenanceEpochBound) {
            std::cout << "Execution provenance epoch binding: BOUND; id="
                      << result.provenanceEpochId << "; revision="
                      << result.provenanceEpochRevision << "; state="
                      << result.provenanceEpochState << "; condition="
                      << result.provenanceCondition << "; observer-start="
                      << result.provenanceEpochObserverStartSequence << "; checkpoint="
                      << result.provenanceEpochCheckpointSequence << '\n';
        } else {
            std::cout << "Execution provenance epoch binding: UNAVAILABLE; reason="
                      << result.provenanceEpochBindingReason << '\n';
        }
    }
    if (!result.sourceReplayVerified) {
        std::cout << "Source replay: NOT REQUESTED; provide --archive SESSION_DIR for derivation verification\n";
    } else {
        std::cout << "Source replay: VERIFIED\n";
    }
    if (result.evidenceBindingPresent) {
        std::cout << "Evidence index binding: "
                  << (result.evidenceBindingVerified ? "VERIFIED" : "PRESENT / NOT REVERIFIED")
                  << '\n';
    } else {
        std::cout << "Evidence index binding: none\n";
    }
    return 0;
}

} // namespace

int executeCoverageCommand(const ParseResult& parsed) {
    if (parsed.command == CommandKind::CoverageLedger) return printCoverage(parsed);
    if (parsed.command == CommandKind::TrustPosture) return printTrustPosture(parsed);
    if (parsed.command == CommandKind::ProveNoNetwork) return printNoNetworkProof(parsed);
    if (parsed.command == CommandKind::ProofVerify) return verifyCapsule(parsed);
    std::cerr << "Unsupported coverage/provable-answer command\n";
    return 1;
}

} // namespace rescue
