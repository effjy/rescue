#include "rescue/app.hpp"

#include "rescue/investigation.hpp"

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <map>
#include <ncurses.h>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace rescue {
namespace {

using ProcessIdentity = std::pair<int, std::uint64_t>;

bool parseTicks(const ObservationContext& context, std::uint64_t& ticks) {
    const auto found = context.attributes.find("start_time_ticks");
    if (found == context.attributes.end() || found->second.empty()) return false;
    const char* begin = found->second.data();
    const char* end = begin + found->second.size();
    const auto parsed = std::from_chars(begin, end, ticks);
    return parsed.ec == std::errc{} && parsed.ptr == end && ticks > 0U;
}

bool parseTicks(const Observation& observation, std::uint64_t& ticks) {
    const auto found = observation.attributes.find("start_time_ticks");
    if (found == observation.attributes.end() || found->second.empty()) return false;
    const char* begin = found->second.data();
    const char* end = begin + found->second.size();
    const auto parsed = std::from_chars(begin, end, ticks);
    return parsed.ec == std::errc{} && parsed.ptr == end && ticks > 0U;
}

} // namespace

void RescueApp::selectInvestigation(int direction) {
    std::vector<ProcessIdentity> candidates;
    std::set<ProcessIdentity> seen;
    auto add = [&](int pid, std::uint64_t ticks) {
        if (pid <= 0 || ticks == 0U) return;
        const auto current = processes_.find(pid);
        if (current == processes_.end() || current->second.startTimeTicks != ticks) return;
        const ProcessIdentity identity{pid, ticks};
        if (seen.insert(identity).second) candidates.push_back(identity);
    };

    std::vector<std::pair<std::string, Finding>> activeFindings;
    for (const auto& item : findings_) {
        if (item.second.active) activeFindings.push_back(item);
    }
    std::sort(activeFindings.begin(), activeFindings.end(),
              [](const auto& left, const auto& right) {
        if (left.second.severity != right.second.severity) {
            return static_cast<int>(left.second.severity) >
                   static_cast<int>(right.second.severity);
        }
        return left.second.firstSeen > right.second.firstSeen;
    });
    for (const auto& [key, finding] : activeFindings) {
        (void)finding;
        const auto context = findingContexts_.find(key);
        if (context == findingContexts_.end() || !context->second.pid) continue;
        std::uint64_t ticks = 0U;
        if (parseTicks(context->second, ticks)) add(*context->second.pid, ticks);
    }

    for (const auto& [id, incident] : incidents_) {
        (void)id;
        if (!incident.active || !incident.pid) continue;
        const auto process = processes_.find(*incident.pid);
        if (process != processes_.end()) add(process->first, process->second.startTimeTicks);
    }

    for (auto iterator = observations_.rbegin(); iterator != observations_.rend(); ++iterator) {
        if (!iterator->pid) continue;
        std::uint64_t ticks = 0U;
        if (parseTicks(*iterator, ticks)) add(*iterator->pid, ticks);
        if (candidates.size() >= 256U) break;
    }
    for (const auto& [pid, process] : processes_) add(pid, process.startTimeTicks);

    if (candidates.empty()) {
        showInvestigation_ = false;
        investigationPid_ = -1;
        investigationStartTimeTicks_ = 0U;
        return;
    }

    const ProcessIdentity current{investigationPid_, investigationStartTimeTicks_};
    auto selected = std::find(candidates.begin(), candidates.end(), current);
    std::ptrdiff_t index = selected == candidates.end()
        ? 0 : std::distance(candidates.begin(), selected);
    if (showInvestigation_ && direction != 0) {
        const std::ptrdiff_t count = static_cast<std::ptrdiff_t>(candidates.size());
        index = (index + static_cast<std::ptrdiff_t>(direction)) % count;
        if (index < 0) index += count;
    }
    investigationPid_ = candidates[static_cast<std::size_t>(index)].first;
    investigationStartTimeTicks_ = candidates[static_cast<std::size_t>(index)].second;
    showInvestigation_ = true;
}

ProcessInvestigation RescueApp::currentInvestigation() const {
    CollectorSnapshot snapshot;
    snapshot.processes = processes_;
    snapshot.memoryMaps = memoryMaps_;
    snapshot.sockets = sockets_;
    snapshot.persistence = persistence_;
    InvestigationLimits limits;
    limits.maximumMappings = 96U;
    limits.maximumSockets = 64U;
    limits.maximumObservations = 128U;
    ProcessInvestigation result = buildProcessInvestigation(
        snapshot, investigationPid_, investigationStartTimeTicks_, findings_,
        findingContexts_, incidents_, observations_, limits);
    result.watchSessionId = options_.watchSessionId;
    result.archiveDirectory = observationArchive_.health().sessionDirectory;
    result.historyStatus = "live in-memory watch state; observation sequences reference the active archive/evidence chain";
    return result;
}

void RescueApp::drawInvestigation(int y, int height, int width) {
    if (height <= 0 || width <= 4) return;
    if (investigationPid_ <= 0 || investigationStartTimeTicks_ == 0U) {
        mvprintw(y, 2, "No process identity is available for investigation.");
        return;
    }
    const ProcessInvestigation item = currentInvestigation();
    int row = 0;
    auto line = [&](const std::string& value, int color = 1, bool bold = false) {
        if (row >= height) return;
        attron(COLOR_PAIR(color) | (bold ? A_BOLD : A_NORMAL));
        mvprintw(y + row, 2, "%s", truncate(value, width - 4).c_str());
        attroff(COLOR_PAIR(color) | (bold ? A_BOLD : A_NORMAL));
        ++row;
    };

    std::string identity = "PID " + std::to_string(item.pid) +
        " start=" + std::to_string(item.startTimeTicks) +
        (item.processPresent ? " PRESENT" : " EXITED/REUSED");
    if (item.processPresent && !item.process.name.empty()) identity += "  " + item.process.name;
    line(identity, item.processPresent ? 5 : 3, true);
    if (item.processPresent) {
        line("exe: " + item.process.exe);
        line("uid=" + std::to_string(item.process.uid) +
             " parent=" + std::to_string(item.process.parentPid) +
             " tracer=" + std::to_string(item.process.tracerPid) +
             " package-map=" + item.packageIntegrityState);
        line("cgroup=" + item.process.cgroup + "  netns=" + item.process.netNamespace);
    }

    std::string ancestry = "ancestry:";
    for (const auto& parent : item.ancestry) {
        ancestry += " " + std::to_string(parent.pid);
        if (!parent.name.empty()) ancestry += "/" + parent.name;
        ancestry += " <-";
    }
    if (item.ancestry.empty()) ancestry += " unavailable";
    if (item.ancestryTruncated) ancestry += " TRUNC";
    if (item.ancestryCycle) ancestry += " CYCLE-REJECTED";
    line(ancestry);

    line("MemX retained=" + std::to_string(item.mappings.size()) +
         " expected-jit=" + std::to_string(item.expectedJitMappings) +
         " non-jit-wx=" + std::to_string(item.unexplainedWritableExecutableMappings) +
         " deleted=" + std::to_string(item.deletedExecutableMappings) +
         " | sockets=" + std::to_string(item.sockets.size()) +
         " | findings=" + std::to_string(item.findings.size()) +
         " incidents=" + std::to_string(item.incidents.size()),
         item.unexplainedWritableExecutableMappings > 0U || item.deletedExecutableMappings > 0U
             ? 3 : 2, true);

    for (const auto& finding : item.findings) {
        line(std::string(severityName(finding.finding.severity)) + " finding: " +
             finding.finding.message, severityColor(finding.finding.severity), true);
        if (row >= height - 2) break;
    }
    for (const auto& mapping : item.mappings) {
        const ProcessInfo* process = item.processPresent ? &item.process : nullptr;
        const bool jit = expectedJitWritableExecutableMapping(mapping, process);
        const bool deleted = mapping.deleted && mapping.kind != ExecutableMappingKind::Memfd;
        const bool wx = mapping.writable && mapping.executable && !jit;
        if (!jit && !deleted && !wx) continue;
        const std::string classification = deleted ? "deleted" : (wx ? "confirmed-wx" : "expected-jit");
        line("map " + classification + ": " +
             (mapping.path.empty() ? "[anonymous]" : mapping.path),
             deleted || wx ? 3 : 6);
        if (row >= height - 2) break;
    }
    for (const auto& socket : item.sockets) {
        std::string value = "socket " + socket.protocol + " " + socket.localEndpoint;
        if (!socket.remoteEndpoint.empty()) value += " -> " + socket.remoteEndpoint;
        line(value, 6);
        if (row >= height - 2) break;
    }
    if (!item.observations.empty() && row < height - 1) {
        const auto& observation = item.observations.back();
        line("latest observation/archive ref #" + std::to_string(observation.sequence) +
             " [" + observation.source + "] " + observation.message,
             severityColor(observation.severity));
    }
    if (row < height) {
        line("i/Right/Down next  Left/Up previous  Esc close | CLI: rescue investigate --pid " +
             std::to_string(item.pid) + " --start-time " +
             std::to_string(item.startTimeTicks), 5);
    }
}
} // namespace rescue
