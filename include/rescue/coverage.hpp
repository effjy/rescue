#pragma once

#include "rescue/archive_verify.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

enum class CoverageState {
    Complete,
    Reconciled,
    Degraded,
    Lost,
    Unavailable,
    Indeterminate
};

const char* coverageStateName(CoverageState state);

struct CoverageInterval {
    std::string domain;
    CoverageState state{CoverageState::Indeterminate};
    std::uint64_t firstSequence{0U};
    std::uint64_t lastSequence{0U};
    std::string reason;
};

struct CoverageLimits {
    std::size_t maximumArchiveSegments{4096U};
    std::size_t maximumArchiveRecords{250000U};
    std::size_t maximumArchiveLineBytes{2U * 1024U * 1024U};
    std::size_t maximumChallengeRecords{4096U};
};

struct CoverageChallengeRecord {
    std::string challengeId;
    std::string templateName;
    std::string status;
    std::uint64_t issuedSequence{0U};
    std::uint64_t resultSequence{0U};
    bool manual{false};
    bool deadlineReached{false};
    bool processGenerated{false};
    bool networkGenerated{false};
    bool filesystemGenerated{false};
    bool processObserved{false};
    bool networkObserved{false};
    bool filesystemObserved{false};
    bool filesystemCreateObserved{false};
    bool filesystemWriteObserved{false};
    bool filesystemRenameObserved{false};
    bool filesystemRemoveObserved{false};
    std::uint64_t processLatencyMilliseconds{0U};
    std::uint64_t networkLatencyMilliseconds{0U};
    std::uint64_t filesystemLatencyMilliseconds{0U};
    std::string cleanupResult;
};

struct CoverageLatencyCalibration {
    std::size_t samples{0U};
    std::size_t rejectedSamples{0U};
    bool latencyAvailable{false};
    std::uint64_t medianMilliseconds{0U};
    std::uint64_t madMilliseconds{0U};
    bool graceAvailable{false};
    std::uint64_t graceMilliseconds{0U};
};

struct CoverageChallengeTemplateCalibration {
    std::string templateName;
    std::size_t issued{0U};
    std::size_t completed{0U};
    std::size_t successful{0U};
    std::size_t partial{0U};
    std::size_t missed{0U};
    std::size_t generatorErrors{0U};
    std::size_t aborted{0U};
    std::size_t unresolved{0U};
    CoverageLatencyCalibration process;
    CoverageLatencyCalibration network;
    CoverageLatencyCalibration filesystem;
};

struct CoverageChallengeCalibration {
    std::size_t issued{0U};
    std::size_t completed{0U};
    std::size_t successful{0U};
    std::size_t partial{0U};
    std::size_t missed{0U};
    std::size_t generatorErrors{0U};
    std::size_t aborted{0U};
    std::size_t unresolved{0U};
    bool processLatencyAvailable{false};
    std::uint64_t processMedianMilliseconds{0U};
    std::uint64_t processMadMilliseconds{0U};
    bool networkLatencyAvailable{false};
    std::uint64_t networkMedianMilliseconds{0U};
    std::uint64_t networkMadMilliseconds{0U};
    bool filesystemLatencyAvailable{false};
    std::uint64_t filesystemMedianMilliseconds{0U};
    std::uint64_t filesystemMadMilliseconds{0U};
    std::vector<CoverageChallengeTemplateCalibration> byTemplate;
};

struct CoverageLedger {
    bool valid{false};
    ArchiveVerificationResult archive;
    std::uint64_t recordsScanned{0U};
    std::vector<CoverageInterval> intervals;
    std::vector<CoverageChallengeRecord> challenges;
    CoverageChallengeCalibration challengeCalibration;
    std::vector<std::string> errors;
    std::vector<std::string> notes;
};

enum class ProvableAnswerStatus {
    ProvenWithinCoverage,
    Disproven,
    Indeterminate
};

const char* provableAnswerStatusName(ProvableAnswerStatus status);

enum class ClaimDependencyState {
    Satisfied,
    Blocked,
    Contradicted
};

const char* claimDependencyStateName(ClaimDependencyState state);

struct ClaimDependency {
    std::string id;
    ClaimDependencyState state{ClaimDependencyState::Blocked};
    std::uint64_t firstSequence{0U};
    std::uint64_t lastSequence{0U};
    std::string summary;
    std::vector<std::uint64_t> evidenceSequences;
};

struct NoNetworkClaim {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t firstSequence{0U};
    std::uint64_t lastSequence{0U};
};

struct ProvableAnswer {
    bool valid{false};
    ProvableAnswerStatus status{ProvableAnswerStatus::Indeterminate};
    std::string claim;
    std::uint64_t firstSequence{0U};
    std::uint64_t lastSequence{0U};
    std::vector<std::uint64_t> evidenceSequences;
    std::vector<ClaimDependency> dependencies;
    std::vector<std::string> blockers;
    std::vector<std::string> notes;
    CoverageLedger coverage;
};

CoverageLedger buildCoverageLedger(
    const std::string& archiveDirectory,
    const CoverageLimits& limits = CoverageLimits{});

ProvableAnswer proveNoNetworkActivity(
    const std::string& archiveDirectory,
    const NoNetworkClaim& claim,
    const CoverageLimits& limits = CoverageLimits{});

} // namespace rescue
