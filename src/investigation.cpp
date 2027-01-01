#include "rescue/investigation.hpp"

#include "rescue/memory_maps.hpp"
#include "rescue/observation.hpp"
#include "rescue/types.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <charconv>
#include <iomanip>
#include <set>
#include <sstream>
#include <string>
#include <utility>

namespace rescue {
namespace {

bool parseUnsigned(const std::string& text, std::uint64_t& value) {
    if (text.empty()) return false;
    const char* begin = text.data();
    const char* end = begin + text.size();
    const auto result = std::from_chars(begin, end, value);
    return result.ec == std::errc{} && result.ptr == end;
}

std::string normalizedExecutablePath(std::string path) {
    constexpr const char* deletedSuffix = " (deleted)";
    const std::size_t suffixBytes = std::char_traits<char>::length(deletedSuffix);
    if (path.size() >= suffixBytes &&
        path.compare(path.size() - suffixBytes, suffixBytes, deletedSuffix) == 0) {
        path.resize(path.size() - suffixBytes);
    }
    return path;
}

bool contextMatchesIdentity(const ObservationContext& context, int pid,
                            std::uint64_t startTimeTicks) {
    if (!context.pid || *context.pid != pid) return false;
    const auto ticks = context.attributes.find("start_time_ticks");
    if (ticks == context.attributes.end()) return false;
    std::uint64_t parsed = 0U;
    return parseUnsigned(ticks->second, parsed) && parsed == startTimeTicks;
}

bool ownerContainsPid(const NetworkSocket& socket, int pid) {
    return std::any_of(socket.owners.begin(), socket.owners.end(),
                       [pid](const SocketOwner& owner) { return owner.pid == pid; });
}

bool incidentIdMatchesIdentity(const IncidentCase& incident, int pid,
                               std::uint64_t startTimeTicks) {
    const std::string prefix = "pid:" + std::to_string(pid) + ":";
    if (incident.id.rfind(prefix, 0U) != 0U) return false;
    const std::size_t identityEnd = incident.id.find(':', prefix.size());
    if (identityEnd == std::string::npos) return false;
    std::uint64_t parsed = 0U;
    return parseUnsigned(incident.id.substr(prefix.size(), identityEnd - prefix.size()), parsed) &&
           parsed == startTimeTicks;
}

std::string mappingPermissions(const ExecutableMapping& mapping) {
    std::string result;
    result.push_back(mapping.readable ? 'r' : '-');
    result.push_back(mapping.writable ? 'w' : '-');
    result.push_back(mapping.executable ? 'x' : '-');
    result.push_back(mapping.privateMapping ? 'p' : 's');
    return result;
}

std::uint64_t mappingBytes(const ExecutableMapping& mapping) {
    return mapping.endAddress >= mapping.startAddress
        ? mapping.endAddress - mapping.startAddress : 0U;
}

std::string truncateText(const std::string& text, std::size_t width) {
    if (width == 0U) return {};
    if (text.size() <= width) return text;
    if (width <= 3U) return text.substr(0U, width);
    return text.substr(0U, width - 3U) + "...";
}

std::string processLabel(const ProcessInfo& process) {
    std::string result = "PID " + std::to_string(process.pid);
    if (!process.name.empty()) result += " " + process.name;
    if (!process.exe.empty()) result += " -> " + process.exe;
    return result;
}

} // namespace

bool observationMatchesProcessIdentity(const Observation& observation, int pid,
                                       std::uint64_t startTimeTicks,
                                       bool requireStartTime) {
    if (!observation.pid || *observation.pid != pid) return false;
    const auto ticks = observation.attributes.find("start_time_ticks");
    if (ticks == observation.attributes.end()) return !requireStartTime;
    std::uint64_t parsed = 0U;
    return parseUnsigned(ticks->second, parsed) && parsed == startTimeTicks;
}

ProcessInvestigation buildProcessInvestigation(
    const CollectorSnapshot& snapshot,
    int pid,
    std::uint64_t startTimeTicks,
    const std::map<std::string, Finding>& findings,
    const std::map<std::string, ObservationContext>& findingContexts,
    const std::map<std::string, IncidentCase>& incidents,
    const std::vector<Observation>& observations,
    const InvestigationLimits& limits,
    const std::set<std::uint64_t>* exactIdentitySequences) {
    ProcessInvestigation result;
    result.pid = pid;
    result.startTimeTicks = startTimeTicks;

    const auto process = snapshot.processes.find(pid);
    if (process != snapshot.processes.end() &&
        process->second.startTimeTicks == startTimeTicks) {
        result.processPresent = true;
        result.process = process->second;
    } else {
        result.process.pid = pid;
        result.process.startTimeTicks = startTimeTicks;
    }

    if (result.processPresent) {
        std::set<std::pair<int, std::uint64_t>> seen;
        ProcessInfo current = result.process;
        while (current.parentPid > 0) {
            if (result.ancestry.size() >= limits.maximumAncestry) {
                result.ancestryTruncated = true;
                break;
            }
            const auto parent = snapshot.processes.find(current.parentPid);
            if (parent == snapshot.processes.end()) {
                result.ancestryMissingParent = true;
                break;
            }
            const auto identity = std::make_pair(parent->second.pid,
                                                 parent->second.startTimeTicks);
            if (!seen.insert(identity).second ||
                (parent->second.pid == result.pid &&
                 parent->second.startTimeTicks == result.startTimeTicks)) {
                result.ancestryCycle = true;
                break;
            }
            result.ancestry.push_back(parent->second);
            current = parent->second;
        }

        const std::string executable = normalizedExecutablePath(result.process.exe);
        const auto package = snapshot.persistence.packageIntegrity.find(executable);
        if (package != snapshot.persistence.packageIntegrity.end()) {
            result.packageIntegrityState = package->second;
        }
    }

    std::vector<ExecutableMapping> matchingMappings;
    for (const auto& mapping : snapshot.memoryMaps.records) {
        if (mapping.pid != pid || mapping.processStartTimeTicks != startTimeTicks) continue;
        const ProcessInfo* processInfo = result.processPresent ? &result.process : nullptr;
        if (expectedJitWritableExecutableMapping(mapping, processInfo)) {
            ++result.expectedJitMappings;
        } else if (mapping.writable && mapping.executable) {
            ++result.unexplainedWritableExecutableMappings;
        }
        if (mapping.deleted && mapping.kind != ExecutableMappingKind::Memfd) {
            ++result.deletedExecutableMappings;
        }
        matchingMappings.push_back(mapping);
    }
    std::stable_sort(matchingMappings.begin(), matchingMappings.end(),
                     [&](const ExecutableMapping& left, const ExecutableMapping& right) {
        const ProcessInfo* processInfo = result.processPresent ? &result.process : nullptr;
        const bool leftJit = expectedJitWritableExecutableMapping(left, processInfo);
        const bool rightJit = expectedJitWritableExecutableMapping(right, processInfo);
        const int leftRank = (left.deleted && left.kind != ExecutableMappingKind::Memfd) ? 0
            : (left.writable && left.executable && !leftJit ? 1 : (leftJit ? 2 : 3));
        const int rightRank = (right.deleted && right.kind != ExecutableMappingKind::Memfd) ? 0
            : (right.writable && right.executable && !rightJit ? 1 : (rightJit ? 2 : 3));
        if (leftRank != rightRank) return leftRank < rightRank;
        return left.startAddress < right.startAddress;
    });
    if (matchingMappings.size() > limits.maximumMappings) {
        matchingMappings.resize(limits.maximumMappings);
        result.mappingsTruncated = true;
    }
    result.mappings = std::move(matchingMappings);

    // Socket owners currently carry a PID but no independent start-time value. They are safe
    // to join only when the current process snapshot confirms that this exact identity still
    // owns the PID. Historical/exited identities must never inherit sockets from a reused PID.
    if (result.processPresent) {
        for (const auto& socket : snapshot.sockets.records) {
            if (!ownerContainsPid(socket, pid)) continue;
            if (result.sockets.size() < limits.maximumSockets) {
                result.sockets.push_back(socket);
            } else {
                result.socketsTruncated = true;
            }
        }
    }

    std::vector<InvestigationFinding> matchedFindings;
    for (const auto& [key, finding] : findings) {
        if (!finding.active) continue;
        const auto context = findingContexts.find(key);
        if (context == findingContexts.end() ||
            !contextMatchesIdentity(context->second, pid, startTimeTicks)) continue;
        matchedFindings.push_back({key, finding});
    }
    std::sort(matchedFindings.begin(), matchedFindings.end(),
              [](const InvestigationFinding& left, const InvestigationFinding& right) {
        if (left.finding.severity != right.finding.severity) {
            return static_cast<int>(left.finding.severity) >
                   static_cast<int>(right.finding.severity);
        }
        return left.finding.firstSeen > right.finding.firstSeen;
    });
    if (matchedFindings.size() > limits.maximumFindings) {
        matchedFindings.resize(limits.maximumFindings);
        result.findingsTruncated = true;
    }
    result.findings = std::move(matchedFindings);

    std::set<std::uint64_t> exactObservationSequences;
    if (exactIdentitySequences) exactObservationSequences = *exactIdentitySequences;
    for (auto iterator = observations.rbegin(); iterator != observations.rend(); ++iterator) {
        if (!iterator->pid || *iterator->pid != pid) continue;
        if (!observationMatchesProcessIdentity(*iterator, pid, startTimeTicks, true)) {
            ++result.pidOnlyObservationsOmitted;
            continue;
        }
        exactObservationSequences.insert(iterator->sequence);
        if (result.observations.size() < limits.maximumObservations) {
            result.observations.push_back(*iterator);
        } else {
            result.observationsTruncated = true;
        }
    }
    std::reverse(result.observations.begin(), result.observations.end());

    for (const auto& [id, incident] : incidents) {
        (void)id;
        if (!incident.pid || *incident.pid != pid) continue;
        const bool explicitIdentity = incidentIdMatchesIdentity(incident, pid, startTimeTicks);
        const bool evidenceIdentity = std::any_of(
            incident.evidenceSequences.begin(), incident.evidenceSequences.end(),
            [&](std::uint64_t sequence) {
                return exactObservationSequences.find(sequence) != exactObservationSequences.end();
            });
        if (!explicitIdentity && !evidenceIdentity) {
            ++result.incidentsOmittedWithoutExactIdentity;
            continue;
        }
        if (result.incidents.size() < limits.maximumIncidents) {
            result.incidents.push_back(incident);
        } else {
            result.incidentsTruncated = true;
        }
    }
    std::sort(result.incidents.begin(), result.incidents.end(),
              [](const IncidentCase& left, const IncidentCase& right) {
        if (left.active != right.active) return left.active > right.active;
        if (left.severity != right.severity) {
            return static_cast<int>(left.severity) > static_cast<int>(right.severity);
        }
        return left.lastSeen > right.lastSeen;
    });
    return result;
}

std::string formatProcessInvestigation(const ProcessInvestigation& investigation,
                                       std::size_t terminalWidth) {
    const std::size_t width = std::max<std::size_t>(60U, terminalWidth);
    const bool metadataAvailable = investigation.processPresent ||
                                   investigation.historicalMetadataAvailable;
    std::ostringstream output;
    output << "Rescue process investigation\n"
           << "Identity: PID " << investigation.pid
           << " / start_time_ticks " << investigation.startTimeTicks << '\n';
    if (investigation.historicalArchive) {
        output << "Current state: not queried (finalized archive)\n"
               << "Historical metadata: "
               << (investigation.historicalMetadataAvailable ? "available" : "minimal identity only")
               << '\n';
    } else {
        output << "Current state: " << (investigation.processPresent ? "present" : "not present")
               << '\n';
    }
    if (metadataAvailable) {
        output << "Name: " << investigation.process.name << '\n'
               << "Executable: " << investigation.process.exe << '\n'
               << "Command line: " << investigation.process.commandLine << '\n'
               << "UID: " << investigation.process.uid
               << "  Parent PID: " << investigation.process.parentPid
               << "  Tracer PID: " << investigation.process.tracerPid << '\n'
               << "Cgroup: " << investigation.process.cgroup << '\n'
               << "Network namespace: " << investigation.process.netNamespace << '\n'
               << "Existing package-map coverage: " << investigation.packageIntegrityState << '\n';
    }

    output << "\nAncestry (nearest parent first):\n";
    if (investigation.ancestry.empty()) output << "  none available\n";
    for (const auto& ancestor : investigation.ancestry) {
        output << "  " << truncateText(processLabel(ancestor), width - 2U) << '\n';
    }
    if (investigation.ancestryTruncated) output << "  [ancestry truncated]\n";
    if (investigation.ancestryCycle) output << "  [ancestry cycle rejected]\n";
    if (investigation.ancestryMissingParent) {
        output << (investigation.historicalArchive
            ? "  [parent exact identity not available in reconstructed archive context]\n"
            : "  [parent not present in snapshot]\n");
    }

    output << (investigation.historicalArchive
        ? "\nRecorded executable-memory contexts: "
        : "\nExecutable memory: ")
           << investigation.mappings.size() << " retained for identity"
           << "; expected-jit=" << investigation.expectedJitMappings
           << "; non-jit-wx=" << investigation.unexplainedWritableExecutableMappings
           << "; deleted=" << investigation.deletedExecutableMappings << '\n';
    for (const auto& mapping : investigation.mappings) {
        const ProcessInfo* process = metadataAvailable ? &investigation.process : nullptr;
        std::string classification = "executable";
        if (expectedJitWritableExecutableMapping(mapping, process)) classification = "expected-jit";
        else if (mapping.deleted && mapping.kind != ExecutableMappingKind::Memfd) classification = "deleted";
        else if (mapping.writable && mapping.executable) classification = "confirmed-wx";
        const std::string path = mapping.path.empty() ? "[anonymous]" : mapping.path;
        std::ostringstream line;
        line << "  " << classification << " " << mappingPermissions(mapping)
             << " " << mappingBytes(mapping) << "B " << path;
        output << truncateText(line.str(), width) << '\n';
    }
    if (investigation.mappingsTruncated) output << "  [mapping rows truncated]\n";

    output << (investigation.historicalArchive
        ? "\nRecorded socket/network contexts: "
        : "\nAttributed sockets: ")
           << investigation.sockets.size() << '\n';
    for (const auto& socket : investigation.sockets) {
        std::string line = "  " + socket.protocol + " " + socket.localEndpoint;
        if (!socket.remoteEndpoint.empty()) line += " -> " + socket.remoteEndpoint;
        if (!socket.state.empty()) line += " [" + socket.state + "]";
        output << truncateText(line, width) << '\n';
    }
    if (investigation.socketsTruncated) output << "  [socket rows truncated]\n";

    output << (investigation.historicalArchive
        ? "\nActive findings at archive finalization: "
        : "\nActive findings: ")
           << investigation.findings.size() << '\n';
    for (const auto& item : investigation.findings) {
        output << truncateText("  " + std::string(severityName(item.finding.severity)) +
                               " [" + item.finding.category + "] " + item.finding.message,
                               width) << '\n';
    }
    if (investigation.findingsTruncated) output << "  [finding rows truncated]\n";

    output << (investigation.historicalArchive
        ? "\nReplayed related incidents: "
        : "\nRelated incidents: ")
           << investigation.incidents.size() << '\n';
    for (const auto& incident : investigation.incidents) {
        output << truncateText("  " + std::string(incident.active ? "ACTIVE " : "resolved ") +
                               severityName(incident.severity) + " " + incident.id + ": " +
                               incident.summary, width) << '\n';
        if (!incident.evidenceSequences.empty()) {
            output << "    evidence sequences:";
            for (const auto sequence : incident.evidenceSequences) output << ' ' << sequence;
            output << '\n';
        }
    }
    if (investigation.incidentsTruncated) output << "  [incident rows truncated]\n";
    if (investigation.incidentsOmittedWithoutExactIdentity > 0U) {
        output << "  PID-related incidents omitted because exact start-time identity could not be proven: "
               << investigation.incidentsOmittedWithoutExactIdentity << '\n';
    }

    output << "\nIdentity-bound observations: " << investigation.observations.size();
    if (investigation.historicalArchive) {
        output << " retained of " << investigation.identityObservationCount
               << " observed; sequence range " << investigation.firstIdentitySequence
               << "-" << investigation.lastIdentitySequence;
    }
    output << '\n';
    for (const auto& observation : investigation.observations) {
        std::ostringstream line;
        line << "  #" << observation.sequence << ' '
             << severityName(observation.severity) << " [" << observation.source << "] "
             << observation.message;
        output << truncateText(line.str(), width) << '\n';
    }
    if (investigation.observationsTruncated) output << "  [observation rows truncated]\n";
    if (investigation.pidOnlyObservationsOmitted > 0U) {
        output << "  PID-only observations omitted because start-time identity was absent/mismatched: "
               << investigation.pidOnlyObservationsOmitted << '\n';
    }
    if (!investigation.watchSessionId.empty()) {
        output << "\nWatch session: " << investigation.watchSessionId << '\n';
    }
    if (!investigation.archiveDirectory.empty()) {
        output << "Archive: " << investigation.archiveDirectory << '\n';
    }
    if (investigation.historicalArchive) {
        output << "Archive verification: valid finalized schema-v1 archive; version="
               << investigation.archiveRescueVersion << "; host=" << investigation.archiveHost
               << "; segments=" << investigation.archiveSegments
               << "; records=" << investigation.archiveRecords
               << "; coverage=" << investigation.archiveFirstSequence << '-'
               << investigation.archiveLastSequence << '\n'
               << "Archive replay: " << investigation.archiveRecordsScanned
               << " records, with verification repeated after replay\n";
    }
    output << "History status: " << investigation.historyStatus << '\n';
    if (!investigation.coverageNotes.empty()) {
        output << "Coverage and omission notes:\n";
        for (const auto& note : investigation.coverageNotes) {
            output << "  - " << truncateText(note, width - 4U) << '\n';
        }
    }
    if (investigation.historicalArchive) {
        output << "Trust note: this read-only dossier is reconstructed from a verified finalized "
                  "observation archive. It reports only facts and contexts Rescue actually archived, "
                  "does not infer missing parent identities or current process state, and does not "
                  "treat archive sequence numbers as signed evidence membership without an evidence "
                  "index. This is not proof that the process, host, or kernel was clean.\n";
    } else {
        output << "Trust note: live facts come from one bounded collector snapshot; history is replayed from "
                  "flushed active-watch archive records. PID-only history is omitted rather than attributed "
                  "across possible PID reuse. This is not proof that the process or kernel is clean.\n";
    }
    return output.str();
}

} // namespace rescue
