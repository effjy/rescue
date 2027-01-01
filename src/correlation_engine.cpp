#include "rescue/correlation.hpp"

#include <algorithm>
#include <chrono>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace rescue {
namespace {

void addEvidence(IncidentCase& incident, std::uint64_t sequence) {
    if (std::find(incident.evidenceSequences.begin(), incident.evidenceSequences.end(), sequence) !=
        incident.evidenceSequences.end()) return;
    if (incident.evidenceSequences.size() >= 64U) {
        incident.evidenceSequences.erase(incident.evidenceSequences.begin());
    }
    incident.evidenceSequences.push_back(sequence);
}

bool startsWith(const std::string& value, std::string_view prefix) {
    return value.size() >= prefix.size() &&
           value.compare(0U, prefix.size(), prefix.data(), prefix.size()) == 0;
}

bool browserExecutablePath(const std::string& executable) {
    if (executable.empty()) return false;
    const auto slash = executable.find_last_of('/');
    const std::string basename = slash == std::string::npos ? executable : executable.substr(slash + 1U);
    const bool recognizedName = basename == "firefox" || basename == "firefox-esr" ||
        basename == "chromium" || basename == "chrome" || basename == "google-chrome" ||
        basename == "google-chrome-stable" || basename == "brave" ||
        basename == "brave-browser" || basename == "msedge" ||
        basename == "microsoft-edge";
    if (!recognizedName) return false;

    // Workload context is intentionally narrow. Arbitrary /tmp, home-directory, or
    // /usr/local executables with a browser-looking basename fail closed and retain
    // the generic network-burst case.
    return startsWith(executable, "/usr/bin/") || startsWith(executable, "/usr/lib/") ||
           startsWith(executable, "/usr/lib64/") || startsWith(executable, "/opt/google/chrome/") ||
           startsWith(executable, "/opt/brave.com/brave/") ||
           startsWith(executable, "/opt/microsoft/msedge/") ||
           startsWith(executable, "/snap/firefox/") || startsWith(executable, "/snap/chromium/");
}

bool browserNetworkWorkload(const Observation& observation) {
    const auto executable = observation.attributes.find("executable");
    return executable != observation.attributes.end() && browserExecutablePath(executable->second);
}

} // namespace

void correlateObservationBounded(const Observation& observation,
                                 const std::map<std::string, Finding>& findings,
                                 const std::vector<Observation>& history,
                                 std::map<std::string, IncidentCase>& incidents,
                                 std::size_t maximumCases,
                                 int windowSeconds) {
    const std::time_t now = WallClock::to_time_t(observation.wallTime);
    auto upsert = [&](const std::string& id, Severity severity, const std::string& confidence,
                      const std::string& summary, std::optional<int> pid,
                      const std::set<std::string>& signals,
                      const std::vector<std::uint64_t>& sequences,
                      bool coalesceWithinWindow = false) {
        auto found = incidents.find(id);
        if (found == incidents.end()) {
            if (incidents.size() >= maximumCases) return;
            IncidentCase incident;
            incident.id = id;
            incident.severity = severity;
            incident.confidence = confidence;
            incident.summary = summary;
            incident.firstSeen = now;
            incident.lastSeen = now;
            incident.pid = pid;
            incident.signals = signals;
            for (const auto sequence : sequences) addEvidence(incident, sequence);
            incidents.emplace(id, std::move(incident));
            return;
        }
        const bool sameOccurrence = coalesceWithinWindow && now >= found->second.lastSeen &&
            now - found->second.lastSeen <= static_cast<std::time_t>(std::max(1, windowSeconds));
        found->second.lastSeen = now;
        found->second.severity = severity;
        if (!sameOccurrence) ++found->second.occurrenceCount;
        found->second.resolvedAt = 0;
        found->second.resolutionReason.clear();
        found->second.confidence = confidence;
        found->second.summary = summary;
        found->second.active = true;
        found->second.signals.insert(signals.begin(), signals.end());
        for (const auto sequence : sequences) addEvidence(found->second, sequence);
    };

    if (observation.pid && observation.source == "network") {
        const auto startTicks = observation.attributes.find("start_time_ticks");
        if (startTicks != observation.attributes.end() && !startTicks->second.empty()) {
            const std::string findingKey = "proc-path:" + std::to_string(*observation.pid) +
                ":" + startTicks->second;
            const auto suspicious = findings.find(findingKey);
            if (suspicious != findings.end() && suspicious->second.active) {
                upsert("pid:" + std::to_string(*observation.pid) + ":" +
                           startTicks->second + ":suspicious-network",
                       Severity::High, "high",
                       "A process with a suspicious executable path performed network activity",
                       observation.pid,
                       {"suspicious-executable", "network-activity",
                        "exact-process-identity"},
                       {observation.sequence});
            }
            const std::string identity = std::to_string(*observation.pid) + ":" +
                startTicks->second;
            const auto writable = findings.find("memory-wx:" + identity);
            const auto deleted = findings.find("memory-deleted:" + identity);
            const bool writableExecutable =
                writable != findings.end() && writable->second.active;
            const bool deletedExecutable =
                deleted != findings.end() && deleted->second.active;
            if (writableExecutable || deletedExecutable) {
            std::set<std::string> signals{"network-activity"};
            if (writableExecutable) signals.insert("writable-executable-memory");
            if (deletedExecutable) signals.insert("deleted-executable-mapping");
                upsert("pid:" + identity + ":executable-memory-network",
                   Severity::High, "high",
                   "A process with suspicious executable-memory state performed network activity",
                   observation.pid, signals, {observation.sequence});
            }
        }
    }

    if (observation.pid && observation.source == "network") {
        const auto backend = observation.attributes.find("backend");
        const auto eventKind = observation.attributes.find("network_event");
        const auto startTicks = observation.attributes.find("start_time_ticks");
        if (backend != observation.attributes.end() && backend->second == "conntrack" &&
            eventKind != observation.attributes.end() &&
            eventKind->second == "connection_opened" &&
            startTicks != observation.attributes.end() && !startTicks->second.empty()) {
            const auto cutoff = observation.wallTime -
                std::chrono::seconds(std::max(1, windowSeconds));
            std::set<std::string> remoteEndpoints;
            std::vector<std::uint64_t> sequences;
            for (auto iterator = history.rbegin(); iterator != history.rend(); ++iterator) {
                if (iterator->wallTime < cutoff) break;
                if (!iterator->pid || *iterator->pid != *observation.pid ||
                    iterator->source != "network") continue;
                const auto historicalTicks = iterator->attributes.find("start_time_ticks");
                if (historicalTicks == iterator->attributes.end() ||
                    historicalTicks->second != startTicks->second) continue;
                const auto historicalBackend = iterator->attributes.find("backend");
                const auto historicalKind = iterator->attributes.find("network_event");
                if (historicalBackend == iterator->attributes.end() ||
                    historicalBackend->second != "conntrack" ||
                    historicalKind == iterator->attributes.end() ||
                    historicalKind->second != "connection_opened") continue;
                sequences.push_back(iterator->sequence);
                const auto remote = iterator->attributes.find("remote_endpoint");
                if (remote != iterator->attributes.end() && !remote->second.empty()) {
                    remoteEndpoints.insert(remote->second);
                }
                if (sequences.size() >= 8U) break;
            }
            if (sequences.size() >= 3U && remoteEndpoints.size() >= 3U &&
                !browserNetworkWorkload(observation)) {
                std::reverse(sequences.begin(), sequences.end());
                upsert("pid:" + std::to_string(*observation.pid) + ":" +
                           startTicks->second + ":kernel-network-burst",
                       Severity::Medium, "medium",
                       "A process opened kernel-observed connections to several distinct remote endpoints",
                       observation.pid,
                       {"kernel-network-events", "multiple-remote-endpoints",
                        "exact-process-identity"},
                       sequences, true);
            }
        }
    }

    const auto findingState = observation.attributes.find("finding_state");
    const bool activatedFinding = findingState != observation.attributes.end() &&
                                  findingState->second == "active";
    if (activatedFinding && observation.source == "persistence") {
        const auto cutoff = observation.wallTime -
            std::chrono::seconds(std::max(1, windowSeconds));
        for (auto iterator = history.rbegin(); iterator != history.rend(); ++iterator) {
            if (iterator->wallTime < cutoff) break;
            if (iterator->sequence == observation.sequence) continue;
            if (iterator->severity != Severity::High ||
                (iterator->source != "process" && iterator->source != "network")) continue;
            upsert("global:persistence-after-high-signal", Severity::High, "medium",
                   "A persistence-sensitive change followed a recent high-severity process or network signal",
                   iterator->pid,
                   {"persistence-change", "recent-high-signal"},
                   {iterator->sequence, observation.sequence});
            break;
        }
    }

    const auto integrityFailure = observation.attributes.find("integrity_failure");
    if (activatedFinding && observation.source == "package-integrity" &&
        integrityFailure != observation.attributes.end() &&
        integrityFailure->second == "true") {
        upsert("global:package-integrity", Severity::High, "high",
               "A checksum-tracked package file is missing or has a checksum mismatch",
               observation.pid,
               {"package-integrity-failure"},
               {observation.sequence});
    }

    const auto policyDrift = observation.attributes.find("policy_drift");
    if (activatedFinding && observation.source == "package-policy" &&
        policyDrift != observation.attributes.end() && policyDrift->second == "true") {
        upsert("global:package-policy-drift", Severity::Medium, "high",
               "Current package and persistence inventory differs from the signed policy",
               observation.pid,
               {"signed-package-policy-drift"},
               {observation.sequence});
    }
}

std::vector<std::string> refreshIncidentCases(
    std::map<std::string, IncidentCase>& incidents,
    const std::map<std::string, Finding>& findings,
    std::time_t now,
    int resolveSeconds) {
    const std::time_t threshold = static_cast<std::time_t>(std::max(1, resolveSeconds));
    auto categoryActive = [&](const std::string& category) {
        return std::any_of(findings.begin(), findings.end(), [&](const auto& item) {
            return item.second.active && item.second.category == category;
        });
    };
    auto findingActive = [&](const std::string& key) {
        const auto found = findings.find(key);
        return found != findings.end() && found->second.active;
    };

    std::vector<std::string> resolved;
    for (auto& [id, incident] : incidents) {
        if (!incident.active || now < incident.lastSeen || now - incident.lastSeen < threshold) continue;
        bool supportingStateActive = false;
        if (id == "global:package-integrity") supportingStateActive = categoryActive("package-integrity");
        else if (id == "global:package-policy-drift") supportingStateActive = categoryActive("package-policy");
        else if (id == "global:persistence-after-high-signal") supportingStateActive = categoryActive("persistence");
        else if (id.find(":suspicious-network") != std::string::npos && incident.pid) {
            const std::string prefix = "pid:" + std::to_string(*incident.pid) + ":";
            const auto suffix = id.rfind(":suspicious-network");
            if (id.rfind(prefix, 0U) == 0U && suffix != std::string::npos &&
                suffix > prefix.size()) {
                const std::string startTicks = id.substr(prefix.size(), suffix - prefix.size());
                supportingStateActive = findingActive("proc-path:" +
                    std::to_string(*incident.pid) + ":" + startTicks);
            }
        } else if (id.find(":executable-memory-network") != std::string::npos && incident.pid) {
            const std::string prefix = "pid:" + std::to_string(*incident.pid) + ":";
            const auto suffix = id.rfind(":executable-memory-network");
            if (id.rfind(prefix, 0U) == 0U && suffix != std::string::npos &&
                suffix > prefix.size()) {
                const std::string startTicks = id.substr(prefix.size(),
                                                          suffix - prefix.size());
                supportingStateActive =
                    findingActive("memory-wx:" + std::to_string(*incident.pid) + ":" +
                                  startTicks) ||
                    findingActive("memory-deleted:" + std::to_string(*incident.pid) + ":" +
                                  startTicks);
            }
        }
        if (supportingStateActive) continue;
        incident.active = false;
        incident.resolvedAt = now;
        incident.resolutionReason = "No supporting signal remained active during the configured resolution interval";
        resolved.push_back(id);
    }
    return resolved;
}

} // namespace rescue
