#pragma once

#include "rescue/archive_verify.hpp"
#include "rescue/investigation.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

struct FinalizedInvestigationLimits {
    std::size_t maximumArchiveSegments{4096U};
    std::size_t maximumArchiveRecords{250000U};
    std::size_t maximumArchiveLineBytes{2U * 1024U * 1024U};
    std::size_t maximumCorrelationHistory{8192U};
    std::size_t maximumReplayedFindings{10000U};
    InvestigationLimits investigation;
};

struct FinalizedInvestigationResult {
    bool valid{false};
    ArchiveVerificationResult archive;
    ProcessInvestigation investigation;
    std::uint64_t recordsScanned{0U};
    std::uint64_t identityObservations{0U};
    std::uint64_t pidOnlyObservationsOmitted{0U};
    std::uint64_t malformedMappingContexts{0U};
    std::uint64_t malformedSocketContexts{0U};
    bool findingReplayBounded{false};
    bool correlationHistoryBounded{false};
    std::vector<std::string> errors;
    std::vector<std::string> omissions;
};

FinalizedInvestigationResult investigateFinalizedArchive(
    const std::string& archiveDirectory,
    int pid,
    std::uint64_t startTimeTicks,
    std::size_t historyLimit,
    const FinalizedInvestigationLimits& limits = FinalizedInvestigationLimits{});

} // namespace rescue
