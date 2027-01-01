#pragma once

#include "rescue/collector_protocol.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rescue {

struct InvestigationLimits {
    std::size_t maximumAncestry{32U};
    std::size_t maximumMappings{128U};
    std::size_t maximumSockets{128U};
    std::size_t maximumFindings{64U};
    std::size_t maximumIncidents{64U};
    std::size_t maximumObservations{256U};
};

struct InvestigationFinding {
    std::string key;
    Finding finding;
};

struct ProcessInvestigation {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    bool processPresent{false};
    bool historicalArchive{false};
    bool historicalMetadataAvailable{false};
    ProcessInfo process;

    std::vector<ProcessInfo> ancestry;
    bool ancestryTruncated{false};
    bool ancestryCycle{false};
    bool ancestryMissingParent{false};

    std::string packageIntegrityState{"not-covered-by-current-package-map"};
    std::vector<ExecutableMapping> mappings;
    bool mappingsTruncated{false};
    std::uint64_t expectedJitMappings{0U};
    std::uint64_t unexplainedWritableExecutableMappings{0U};
    std::uint64_t deletedExecutableMappings{0U};

    std::vector<NetworkSocket> sockets;
    bool socketsTruncated{false};

    std::vector<InvestigationFinding> findings;
    bool findingsTruncated{false};
    std::vector<IncidentCase> incidents;
    bool incidentsTruncated{false};
    std::uint64_t incidentsOmittedWithoutExactIdentity{0U};
    std::vector<Observation> observations;
    bool observationsTruncated{false};
    std::uint64_t pidOnlyObservationsOmitted{0U};

    std::string watchSessionId;
    std::string archiveDirectory;
    std::string archiveRescueVersion;
    std::string archiveHost;
    std::uint64_t archiveRecords{0U};
    std::uint64_t archiveSegments{0U};
    std::uint64_t archiveFirstSequence{0U};
    std::uint64_t archiveLastSequence{0U};
    std::uint64_t archiveRecordsScanned{0U};
    std::uint64_t identityObservationCount{0U};
    std::uint64_t firstIdentitySequence{0U};
    std::uint64_t lastIdentitySequence{0U};
    std::vector<std::string> coverageNotes;
    std::string historyStatus{"not requested"};
};

bool observationMatchesProcessIdentity(const Observation& observation, int pid,
                                       std::uint64_t startTimeTicks,
                                       bool requireStartTime = true);

ProcessInvestigation buildProcessInvestigation(
    const CollectorSnapshot& snapshot,
    int pid,
    std::uint64_t startTimeTicks,
    const std::map<std::string, Finding>& findings,
    const std::map<std::string, ObservationContext>& findingContexts,
    const std::map<std::string, IncidentCase>& incidents,
    const std::vector<Observation>& observations,
    const InvestigationLimits& limits = InvestigationLimits{},
    const std::set<std::uint64_t>* exactIdentitySequences = nullptr);

std::string formatProcessInvestigation(const ProcessInvestigation& investigation,
                                       std::size_t terminalWidth = 120U);

} // namespace rescue
