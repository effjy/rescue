#include "rescue/app.hpp"

#include "rescue/observation.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace rescue {
namespace {

std::string observationContextHtml(const Observation& observation) {
    std::ostringstream output;
    if (observation.pid) output << "PID " << *observation.pid << " ";
    if (observation.parentPid) output << "PPID " << *observation.parentPid << " ";
    if (observation.uid) output << "UID " << *observation.uid;
    const std::string value = output.str();
    return value.empty() ? "—" : htmlEscape(value);
}

std::string attributesHtml(const Observation& observation) {
    if (observation.attributes.empty()) return "—";
    std::ostringstream output;
    bool first = true;
    for (const auto& [key, value] : observation.attributes) {
        if (!first) output << "<br>";
        first = false;
        output << "<code>" << htmlEscape(key) << "=" << htmlEscape(value) << "</code>";
    }
    return output.str();
}

std::string hexadecimalAddress(std::uint64_t value) {
    std::ostringstream output;
    output << "0x" << std::hex << value;
    return output.str();
}

std::string mappingPermissions(const ExecutableMapping& mapping) {
    std::string value;
    value.push_back(mapping.readable ? 'r' : '-');
    value.push_back(mapping.writable ? 'w' : '-');
    value.push_back(mapping.executable ? 'x' : '-');
    value.push_back(mapping.privateMapping ? 'p' : 's');
    return value;
}

std::string mappingLocation(const ExecutableMapping& mapping) {
    if (!mapping.path.empty()) return mapping.path;
    if (mapping.kind == ExecutableMappingKind::Anonymous) return "anonymous";
    return executableMappingKindName(mapping.kind);
}

bool reportableExecutableMapping(const ExecutableMapping& mapping) {
    return mapping.writable || mapping.deleted ||
           mapping.kind == ExecutableMappingKind::Anonymous ||
           mapping.kind == ExecutableMappingKind::Memfd;
}

std::string executableMappingAssessment(const ExecutableMapping& mapping,
                                        const ProcessInfo* process,
                                        const MemoryMapSnapshot& snapshot) {
    if (mapping.kind == ExecutableMappingKind::Deleted && mapping.writable) {
        return "deleted file + confirmed non-JIT W+X";
    }
    if (mapping.kind == ExecutableMappingKind::Deleted) return "deleted executable file";
    if (mapping.writable && expectedJitWritableExecutableMapping(mapping, process)) {
        return "expected JIT W+X (informational)";
    }
    if (mapping.writable) {
        const auto runtimeContext = executableMemoryRuntimeContext(mapping, process, snapshot);
        if (runtimeContext.plausibleFfiTrampoline) {
            return "confirmed W+X; plausible libffi runtime trampoline context (origin unproven)";
        }
        return "confirmed non-JIT W+X (hardening finding)";
    }
    if (mapping.kind == ExecutableMappingKind::Memfd) return "executable memfd context";
    if (mapping.kind == ExecutableMappingKind::Anonymous) {
        return "anonymous executable context";
    }
    return "inventory";
}

} // namespace

std::string RescueApp::saveReport() {
    const std::string path = options_.reportDirectory + "/rescue-report-" + uniqueFileStamp() + ".html";
    emitTemporalGraphCheckpoint();
    emitExecutableMemoryProvenanceCheckpoint();
    emitExecutionProvenanceEpochCheckpoint();
    emitSensorPrincipalCheckpoint();
    emitStableSocketObjectCheckpoint();
    emitProcessSocketOwnershipCheckpoint();
    emitPersistenceCoherenceCheckpoint();
    emitPersistenceSurfaceCoverageCheckpoint();
    updateBoundedNegativeClaims(true);
    updateEffectObligationLedger(true);
    emitResourceMeterInventoryCheckpoint();
    addObservation(Severity::Info, "report", "Operator requested HTML report: " + path,
                   {{}, {}, {}, {{"path", path}, {"format", "html"}}});
    std::string archiveCheckpointError;
    const bool archiveCheckpointReady = options_.archiveEnabled &&
        !observationArchive_.health().sessionDirectory.empty() &&
        observationArchive_.sealForCheckpoint(archiveCheckpointError);
    if (options_.archiveEnabled && !archiveCheckpointReady) archiveFailurePending_ = true;

    std::map<std::uint64_t, Observation> reportObservations;
    for (const auto& observation : priorityObservations_) {
        reportObservations[observation.sequence] = observation;
    }
    std::size_t recentAdded = 0U;
    for (auto iterator = observations_.rbegin(); iterator != observations_.rend() &&
         recentAdded < options_.reportRecentObservationRows; ++iterator) {
        if (reportObservations.emplace(iterator->sequence, *iterator).second) ++recentAdded;
    }
    std::ostringstream output;

    const auto runtimeSeconds =
        std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - startedAt_).count();
    const PackageIntegrityCounts packageCounts =
        countPackageIntegrityStates(persistence_.packageIntegrity);
    const MemoryMapPolicyCounts memoryPolicyCounts =
        countRetainedMemoryMapPolicy(memoryMaps_, processes_);
    const auto resourceMeterCounts = countResourceMeterCoverageStates(resourceMeters_);
    const auto resourceMeterAttributionCounts = countResourceMeterPrincipalSetStates(resourceMeters_);
    const auto resourceMeterScopeBindingCounts = countResourceMeterScopeDeltaBindingStates(resourceMeters_);
    const auto reportNowUnixMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
    const std::string resourceMeterFreshness = resourceMeterFreshnessState(resourceMeters_, reportNowUnixMs);
    const auto resourceMeterCount = [&resourceMeterCounts](ResourceMeterCoverageState state) {
        const auto iterator = resourceMeterCounts.find(state);
        return iterator == resourceMeterCounts.end() ? 0U : iterator->second;
    };
    const auto resourceMeterAttributionCount = [&resourceMeterAttributionCounts](ResourceMeterPrincipalSetState state) {
        const auto iterator = resourceMeterAttributionCounts.find(state);
        return iterator == resourceMeterAttributionCounts.end() ? 0U : iterator->second;
    };
    const auto resourceMeterScopeBindingCount = [&resourceMeterScopeBindingCounts](ResourceMeterScopeDeltaBindingState state) {
        const auto iterator = resourceMeterScopeBindingCounts.find(state);
        return iterator == resourceMeterScopeBindingCounts.end() ? 0U : iterator->second;
    };
    output << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
           << "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
           << "<title>" << kDisplayVersion << " Report</title><style>"
           << ":root{color-scheme:dark}body{margin:0;background:#08111f;color:#dbeafe;font:15px/1.5 system-ui,sans-serif}"
           << ".wrap{max-width:1500px;margin:auto;padding:28px}.hero{background:linear-gradient(135deg,#0f2742,#101827);border:1px solid #24527d;border-radius:18px;padding:24px}"
           << "h1,h2{margin:.2em 0}h1{color:#67e8f9}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:18px 0}"
           << ".card{background:#0d1b2a;border:1px solid #20364d;border-radius:12px;padding:14px}.big{font-size:28px;font-weight:800}"
           << ".ok{color:#86efac}.low{color:#93c5fd}.medium{color:#fde047}.high{color:#f87171}"
           << "table{width:100%;border-collapse:collapse;background:#0b1726;border-radius:12px;overflow:hidden}th,td{text-align:left;padding:9px;border-bottom:1px solid #20364d;vertical-align:top}th{background:#12263d;position:sticky;top:0}"
           << "code{white-space:pre-wrap;word-break:break-all}.note{color:#94a3b8}.section{margin-top:28px}.pill{display:inline-block;border-radius:999px;padding:3px 9px;background:#19314b;margin-right:6px}"
           << "details{max-width:520px}summary{cursor:pointer;color:#67e8f9}"
           << "</style></head><body><div class=\"wrap\">"
           << "<div class=\"hero\"><h1>" << kDisplayVersion << " — System Integrity Report</h1>"
           << "<p>Generated "
           << htmlEscape(timeString(std::time(nullptr), "%Y-%m-%d %H:%M:%S %Z"))
           << " on " << htmlEscape(hostname_) << ".</p>"
           << "<p><span class=\"pill\">Observation schema v" << kObservationSchemaVersion
           << "</span><span class=\"pill\">" << observations_.size()
           << " live observations</span><span class=\"pill\">"
           << observationArchive_.health().records << " archived records</span></p>"
           << "<p class=\"note\">Read-only heuristic observations. A clean report is not cryptographic proof that the kernel or firmware is uncompromised.</p></div>";

    const auto validity = assessmentValidity();
    const std::string validityClass = validity.state == AssessmentValidityState::Validated
        ? "ok" : (validity.state == AssessmentValidityState::Degraded ? "medium" : "high");
    const int score = integrityScore();
    const std::string scoreClass = score >= 90 ? "ok" : (score >= 65 ? "medium" : "high");
    output << "<div class=\"grid\">"
           << "<div class=\"card\"><div>Assessment validity</div><div class=\"big "
           << validityClass << "\">" << assessmentValidityStateName(validity.state)
           << "</div><div class=\"note\">" << htmlEscape(validity.reason) << "</div></div>"
           << "<div class=\"card\"><div>Triage signal score</div><div class=\"big "
           << scoreClass << "\">" << score << "/100</div>"
           << "<div class=\"note\">Not a cleanliness probability.</div></div>"
           << "<div class=\"card\"><div>Active findings</div><div class=\"big\">"
           << activeFindingCount() << "</div></div>"
           << "<div class=\"card\"><div>Active incidents</div><div class=\"big\">"
           << activeIncidentCount() << "</div></div>"
           << "<div class=\"card\"><div>Retained cases</div><div class=\"big\">"
           << incidents_.size() << "</div></div>"
           << "<div class=\"card\"><div>Monitoring duration</div><div class=\"big\">"
           << htmlEscape(humanDuration(runtimeSeconds)) << "</div></div>"
           << "<div class=\"card\"><div>Visibility</div><div class=\"big\">"
           << (enhancedVisibility() ? "Enhanced" : "User") << "</div></div>"
           << "</div>";

    output << "<div class=\"section\"><h2>Active findings</h2>";
    bool any = false;
    output << "<table><thead><tr><th>Severity</th><th>Category</th><th>First seen</th><th>Finding</th></tr></thead><tbody>";
    for (const auto& [key, finding] : findings_) {
        (void)key;
        if (!finding.active) continue;
        any = true;
        output << "<tr><td class=\"" << severityCss(finding.severity) << "\">"
               << severityName(finding.severity) << "</td><td>"
               << htmlEscape(finding.category) << "</td><td>"
               << htmlEscape(timeString(finding.firstSeen, "%Y-%m-%d %H:%M:%S"))
               << "</td><td>" << htmlEscape(finding.message) << "</td></tr>";
    }
    if (!any) {
        output << "<tr><td colspan=\"4\" class=\"ok\">No active heuristic findings at report time.</td></tr>";
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Bounded incident correlation</h2>"
           << "<p class=\"note\">Deterministic cases link typed observations; they are not probabilistic malware verdicts. Cases have an explicit active/resolved lifecycle.</p>"
           << "<table><thead><tr><th>ID</th><th>Status</th><th>Severity</th><th>Confidence</th><th>Occurrences</th><th>PID</th><th>First/last</th><th>Signals</th><th>Evidence sequences</th><th>Summary / resolution</th></tr></thead><tbody>";
    if (incidents_.empty()) {
        output << "<tr><td colspan=\"10\" class=\"note\">No correlated incident cases.</td></tr>";
    } else {
        for (const auto& [id, incident] : incidents_) {
            std::ostringstream signals;
            bool firstSignal = true;
            for (const auto& signal : incident.signals) {
                if (!firstSignal) signals << ", ";
                firstSignal = false;
                signals << signal;
            }
            std::ostringstream sequences;
            for (std::size_t index = 0; index < incident.evidenceSequences.size(); ++index) {
                if (index != 0U) sequences << ',';
                sequences << incident.evidenceSequences[index];
            }
            output << "<tr><td><code>" << htmlEscape(id) << "</code></td><td class=\""
                   << (incident.active ? "high" : "ok") << "\">"
                   << (incident.active ? "ACTIVE" : "RESOLVED") << "</td><td class=\""
                   << severityCss(incident.severity) << "\">" << severityName(incident.severity)
                   << "</td><td>" << htmlEscape(incident.confidence) << "</td><td>"
                   << incident.occurrenceCount << "</td><td>"
                   << (incident.pid ? std::to_string(*incident.pid) : "—") << "</td><td>"
                   << htmlEscape(timeString(incident.firstSeen, "%Y-%m-%d %H:%M:%S")) << "<br>"
                   << htmlEscape(timeString(incident.lastSeen, "%Y-%m-%d %H:%M:%S"));
            if (!incident.active && incident.resolvedAt > 0) {
                output << "<br>resolved "
                       << htmlEscape(timeString(incident.resolvedAt, "%Y-%m-%d %H:%M:%S"));
            }
            output << "</td><td>" << htmlEscape(signals.str()) << "</td><td><code>"
                   << htmlEscape(sequences.str()) << "</code></td><td>"
                   << htmlEscape(incident.summary);
            if (!incident.resolutionReason.empty()) {
                output << "<br><span class=\"note\">" << htmlEscape(incident.resolutionReason)
                       << "</span>";
            }
            output << "</td></tr>";
        }
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Process reconciliation diagnostics</h2>"
           << "<p class=\"note\">Alpha9 tracks Linux process identity as PID plus /proc start-time ticks. "
           << "CN_PROC task IDs are distinguished from process TGIDs, so a worker-thread exit does not remove its process. "
           << "Processes captured in the synchronized startup snapshot are accepted as initial state.</p>"
           << "<table><thead><tr><th>Status</th><th>Severity</th><th>PID / start</th>"
           << "<th>UID / parent</th><th>Process</th><th>Executable / command</th>"
           << "<th>Cgroup / netns</th><th>Scans</th><th>Reason</th></tr></thead><tbody>";
    if (lastProcessReconciliation_.issues.empty()) {
        output << "<tr><td colspan=\"9\" class=\"ok\">No unresolved process-reconciliation details at report time.</td></tr>";
    } else {
        for (const auto& issue : lastProcessReconciliation_.issues) {
            const auto& process = issue.process;
            output << "<tr><td>" << (issue.active ? "active" : "informational")
                   << "</td><td class=\"" << severityCss(issue.severity) << "\">"
                   << severityName(issue.severity) << "</td><td>PID " << process.pid
                   << "<br><code>" << process.startTimeTicks << "</code></td><td>UID "
                   << process.uid << "<br>PPID " << process.parentPid << "</td><td>"
                   << htmlEscape(process.name) << "</td><td><code>"
                   << htmlEscape(process.exe) << "</code><br><code>"
                   << htmlEscape(process.commandLine) << "</code></td><td><code>"
                   << htmlEscape(process.cgroup) << "</code><br><code>"
                   << htmlEscape(process.netNamespace) << "</code></td><td>"
                   << issue.consecutiveScans << "</td><td><strong>"
                   << htmlEscape(issue.kind) << "</strong><br>"
                   << htmlEscape(issue.reason) << "</td></tr>";
        }
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>System and configuration summary</h2><table><tbody>"
           << row("Host", hostname_) << row("Operating system", osName_) << row("Kernel", kernel_)
           << row("Monitor user", userName_)
           << row("Monitor effective UID", std::to_string(::geteuid()))
           << row("Assessment Validity v1", assessmentValidityStateName(validity.state))
           << row("Assessment validity model", validity.model + "; " + validity.interpretation)
           << row("Assessment validity reason", validity.reason)
           << row("Persistent watch session", options_.watchSessionId.empty()
                    ? "not managed by a persistent broker" : options_.watchSessionId)
           << row("UI lifecycle", options_.persistentWatchChild
                    ? "detachable and resumable with rescue --resume SESSION_ID"
                    : "foreground");
    for (const auto& facet : validity.facets) {
        output << row("Assessment facet: " + facet.id,
                      std::string(facet.required ? "required; " : "context; ") +
                      (facet.satisfied ? "satisfied; " : "not-satisfied; ") + facet.reason);
    }
    output << row("Collector configured mode", collectorModeName(options_.collectorMode))
           << row("Collector runtime state", collectorRuntimeLabel())
           << row("Collector socket", options_.collectorSocketPath)
           << row("Collector peer credentials", collectorHealth_.peerPid >= 0
                    ? "PID " + std::to_string(collectorHealth_.peerPid) + ", UID " +
                      std::to_string(collectorHealth_.peerUid) + ", GID " +
                      std::to_string(collectorHealth_.peerGid)
                    : "not connected")
           << row("Collector health", collectorStatusMessage_)
           << row("Collector session ID", collectorSessionId_.empty() ? "direct" : collectorSessionId_)
           << row("Collector session started", collectorStartedUnixMs_ > 0
                    ? formatUnixMilliseconds(collectorStartedUnixMs_) : "n/a")
           << row("Collector session uptime", humanDuration(
                    static_cast<long long>(collectorUptimeMs_ / 1000U)))
           << row("Collector restarts/reconnects", std::to_string(collectorRestartCount_) +
                    "/" + std::to_string(collectorReconnectCount_))
           << row("Collector client requests/failures", std::to_string(collectorHealth_.requests) +
                    "/" + std::to_string(collectorHealth_.failures))
           << row("Collector server requests/response failures",
                    std::to_string(collectorServerRequests_) + "/" +
                    std::to_string(collectorServerResponseFailures_))
           << row("Collector protocol", "version " + std::to_string(kCollectorProtocolVersion) +
                    ", max frame " + std::to_string(options_.collectorMaxFrameBytes) + " bytes")
           << row("Executable-memory backend", memoryMaps_.available
                    ? memoryMaps_.backend : "unavailable")
           << row("Executable-memory process coverage",
                    std::to_string(memoryMaps_.processesScanned) + "/" +
                    std::to_string(memoryMaps_.processesConsidered) + " scanned; " +
                    std::to_string(memoryMaps_.unreadableProcesses) + " unreadable; " +
                    std::to_string(memoryMaps_.skippedProcesses) + " skipped")
           << row("Executable-memory mappings",
                    std::to_string(memoryMaps_.records.size()) + " retained / " +
                    std::to_string(memoryMaps_.executableMappings) + " observed; " +
                    std::to_string(memoryMaps_.recordsTruncated) + " truncated")
           << row("Executable-memory classes",
                    "anonymous=" + std::to_string(memoryMaps_.anonymousExecutableMappings) +
                    "; memfd=" + std::to_string(memoryMaps_.memfdExecutableMappings) +
                    "; deleted=" + std::to_string(memoryMaps_.deletedExecutableMappings) +
                    "; writable+executable=" +
                    std::to_string(memoryMaps_.writableExecutableMappings) +
                    "; expected-jit-wx-retained=" +
                    std::to_string(memoryPolicyCounts.expectedJitWritableExecutable) +
                    "; non-jit-wx-findings-retained=" +
                    std::to_string(memoryPolicyCounts.unexplainedWritableExecutable) +
                    "; special=" + std::to_string(memoryMaps_.specialExecutableMappings))
           << row("Executable-memory coverage state", memoryMaps_.truncated
                    ? "bounded inventory truncated; see counters below"
                    : (memoryMaps_.available ? "complete within configured bounds" :
                                               "unavailable"))
           << row("Executable identity continuity",
                    "evaluated=" + std::to_string(executableIdentity_.processesEvaluated) +
                    "; coherent=" + std::to_string(executableIdentity_.coherent) +
                    "; path-replaced=" + std::to_string(executableIdentity_.pathReplaced) +
                    "; path-missing=" + std::to_string(executableIdentity_.pathMissing) +
                    "; mapping-conflict=" + std::to_string(executableIdentity_.mappingConflict) +
                    "; indeterminate=" + std::to_string(executableIdentity_.indeterminate) +
                    "; bounded-omitted=" + std::to_string(executableIdentity_.truncated))
           << row("Temporal Consistency Graph v1",
                    "identities=" + std::to_string(temporalGraph_.identitiesEvaluated) +
                    "; nodes=" + std::to_string(temporalGraph_.nodes.size()) +
                    "; edges=" + std::to_string(temporalGraph_.edges.size()) +
                    "; seams=" + std::to_string(temporalGraph_.positiveSeams) +
                    "; indeterminate=" + std::to_string(temporalGraph_.indeterminate) +
                    "; transitions=" + std::to_string(temporalGraphTransitions_))
           << row("Executable-Memory Provenance Continuity v1",
                    "relations=" + std::to_string(executableMemoryProvenance_.relationsEvaluated) +
                    "; coherent=" + std::to_string(executableMemoryProvenance_.coherent) +
                    "; principal-divergence=" +
                    std::to_string(executableMemoryProvenance_.principalDivergence) +
                    "; indeterminate=" + std::to_string(executableMemoryProvenance_.indeterminate) +
                    "; plausible-ffi-context=" +
                    std::to_string(executableMemoryProvenance_.plausibleFfiContext) +
                    "; bounded-omitted=" +
                    std::to_string(executableMemoryProvenance_.boundedOmitted) +
                    "; transitions=" +
                    std::to_string(executableMemoryProvenanceTransitions_))
           << row("Process-event telemetry", processEventRuntimeLabel())
           << row("Process-event backend", processEventHealth_.backend.empty()
                    ? "none" : processEventHealth_.backend)
           << row("Process-event health", processEventStatusMessage_)
           << row("Process events applied", std::to_string(processEventsApplied_))
           << row("Process-event sequence", std::to_string(processEventCursor_) +
                    " / collector " + std::to_string(processEventHealth_.lastSequence))
           << row("Process-event loss counters",
                    "total=" + std::to_string(processEventHealth_.droppedEvents +
                                                processEventCursorLost_) +
                    "; kernel-sequence-gaps=" +
                    std::to_string(processEventHealth_.kernelSequenceGaps) +
                    "; socket-drops=" + std::to_string(processEventHealth_.socketDropEvents) +
                    "; client-cursor-loss=" + std::to_string(processEventCursorLost_) +
                    "; ring-evictions=" + std::to_string(processEventHealth_.ringEvictions) +
                    "; netlink-overruns=" + std::to_string(processEventHealth_.overrunEvents))
           << row("Process-event receive buffer",
                    std::to_string(processEventHealth_.receiveBufferBytes) + " bytes")
           << row("Process reconciliation identity", "PID + /proc start-time ticks")
           << row("Process reconciliation seed",
                    processReconciler_.stats().seeded
                        ? (std::to_string(processReconciler_.stats().seedCount) +
                           " processes at event watermark " +
                           std::to_string(processReconciler_.stats().seedEventSequence) +
                           "; subscription boot ticks=" +
                           std::to_string(processReconciler_.stats().subscriptionBootTicks))
                        : "not seeded")
           << row("Task-aware lifecycle handling",
                    "ignored thread-only fork/exit events=" +
                    std::to_string(processReconciler_.stats().threadLifecycleEventsIgnored) +
                    "; tracked processes=" +
                    std::to_string(processReconciler_.stats().trackedProcesses))
           << row("Process reconciliation outcomes",
                    "snapshot-reconciled=" +
                    std::to_string(processReconciler_.stats().snapshotReconciled) +
                    "; pre-existing restored=" +
                    std::to_string(processReconciler_.stats().preexistingRestored) +
                    "; PID identities replaced=" +
                    std::to_string(processReconciler_.stats().identityReplacements) +
                    "; stale event entries pruned=" +
                    std::to_string(processReconciler_.stats().staleEntriesPruned) +
                    "; active issues=" +
                    std::to_string(lastProcessReconciliation_.activeIssueCount))
           << row("Process reconciliation severity",
                    "Readable, attributable event omissions are LOW then at most MEDIUM; "
                    "HIGH requires persistent incomplete metadata with healthy privileged telemetry")
           << row("Network-event telemetry", networkEventRuntimeLabel())
           << row("Network-event backend", networkEventHealth_.backend.empty() ? "none" : networkEventHealth_.backend)
           << row("Network-event health", networkEventStatusMessage_)
           << row("Network events applied", std::to_string(networkEventsApplied_))
           << row("Network-event loss",
                    "total=" + std::to_string(networkEventHealth_.droppedEvents +
                                                networkEventCursorLost_) +
                    "; kernel-overruns=" + std::to_string(networkEventHealth_.kernelOverruns) +
                    "; client-cursor-loss=" + std::to_string(networkEventCursorLost_) +
                    "; ring-evictions=" + std::to_string(networkEventHealth_.ringEvictions))
           << row("Kernel network events", std::to_string(networkEventHealth_.kernelEvents) +
                    "; overruns=" + std::to_string(networkEventHealth_.kernelOverruns))
           << row("Fallback network events", std::to_string(networkEventHealth_.fallbackEvents))
           << row("Sensor-to-Principal Continuity v1",
                    "PipeWire graph=" + std::string(sensorPrincipal_.graphComplete ? "complete" : "incomplete") +
                    "; active-capture-links=" +
                    std::to_string(sensorPrincipal_.activeCaptureLinksConsidered) +
                    "; relations=" + std::to_string(sensorPrincipal_.relationsEvaluated) +
                    "; coherent=" + std::to_string(sensorPrincipal_.coherent) +
                    "; principal-unresolved=" +
                    std::to_string(sensorPrincipal_.principalUnresolved) +
                    "; epoch-unavailable=" +
                    std::to_string(sensorPrincipal_.epochUnavailable) +
                    "; indeterminate=" + std::to_string(sensorPrincipal_.indeterminate) +
                    "; direct-handles=" +
                    std::to_string(sensorPrincipal_.directHandlesObserved) +
                    "; transitions=" + std::to_string(sensorPrincipalTransitions_))
           << row("Stable Socket Object Continuity v1",
                    "relations=" + std::to_string(stableSocketObjects_.relationsEvaluated) +
                    "; bound=" + std::to_string(stableSocketObjects_.bound) +
                    "; unavailable=" + std::to_string(stableSocketObjects_.unavailable) +
                    "; indeterminate=" + std::to_string(stableSocketObjects_.indeterminate) +
                    "; cookie-collisions=" + std::to_string(stableSocketObjects_.cookieCollisions) +
                    "; tuple-rebindings=" + std::to_string(stableSocketTupleRebindings_) +
                    "; object-tuple-changes=" + std::to_string(stableSocketObjectTupleChanges_))
           << row("Process / Socket Ownership Continuity v1",
                    "relations=" + std::to_string(socketOwnership_.relationsEvaluated) +
                    "; coherent=" + std::to_string(socketOwnership_.coherent) +
                    "; unattributed=" + std::to_string(socketOwnership_.unattributed) +
                    "; identity-conflict=" + std::to_string(socketOwnership_.identityConflict) +
                    "; indeterminate=" + std::to_string(socketOwnership_.indeterminate) +
                    "; shared=" + std::to_string(socketOwnership_.sharedOwnership) +
                    "; bounded-omitted=" + std::to_string(socketOwnership_.boundedOmitted) +
                    "; transitions=" + std::to_string(socketOwnershipTransitions_))
           << row("RIVET Stable Accounting-Scope Delta Binding v1",
                    "records=" + std::to_string(resourceMeters_.records.size()) +
                    "; observed=" + std::to_string(resourceMeterCount(ResourceMeterCoverageState::Observed)) +
                    "; supported=" + std::to_string(resourceMeterCount(ResourceMeterCoverageState::Supported)) +
                    "; inaccessible=" + std::to_string(resourceMeterCount(ResourceMeterCoverageState::Inaccessible)) +
                    "; unsupported=" + std::to_string(resourceMeterCount(ResourceMeterCoverageState::Unsupported)) +
                    "; bounded=" + std::to_string(resourceMeterCount(ResourceMeterCoverageState::Bounded)) +
                    "; indeterminate=" + std::to_string(resourceMeterCount(ResourceMeterCoverageState::Indeterminate)) +
                    "; omitted=" + std::to_string(resourceMeters_.omittedRecords) +
                    "; freshness=" + resourceMeterFreshness +
                    "; delta-window-ms=" + std::to_string(resourceMeters_.deltaWindowMs) +
                    "; compared=" + std::to_string(resourceMeters_.deltaValuesCompared) +
                    "; reset-or-wrap=" + std::to_string(resourceMeters_.resetOrWrapValues) +
                    "; principal-sets=" + std::to_string(resourceMeters_.principalSets.size()) +
                    "; exact=" + std::to_string(resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Exact)) +
                    "; no-live=" + std::to_string(resourceMeterAttributionCount(ResourceMeterPrincipalSetState::NoLivePrincipals)) +
                    "; attr-indeterminate=" + std::to_string(resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Indeterminate)) +
                    "; attribution-complete=" + std::string(resourceMeters_.attributionAssessmentComplete ? "yes" : "no") +
                    "; stable-scope=" + std::to_string(resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::StableExact)) +
                    "; membership-changed=" + std::to_string(resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::PrincipalSetChanged)) +
                    "; attr-unavailable=" + std::to_string(resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::AttributionUnavailable)) +
                    "; per-principal-allocation=not implemented; causality=not claimed; reconciliation=not implemented; classifier=not implemented")
           << row("Persistence inventory", std::to_string(persistence_.entries.size()) +
                    " entries; truncated=" + std::to_string(persistence_.truncatedEntries))
           << row("Persistence Surface Coverage Ledger v1",
                    "inventory-surfaces=" +
                        std::to_string(persistenceSurfaceCoverage_.inventorySurfaces) +
                    "; observed=" + std::to_string(persistenceSurfaceCoverage_.observed) +
                    "; supported=" + std::to_string(persistenceSurfaceCoverage_.supported) +
                    "; inaccessible=" + std::to_string(persistenceSurfaceCoverage_.inaccessible) +
                    "; unsupported=" + std::to_string(persistenceSurfaceCoverage_.unsupported) +
                    "; bounded=" + std::to_string(persistenceSurfaceCoverage_.bounded) +
                    "; indeterminate=" + std::to_string(persistenceSurfaceCoverage_.indeterminate) +
                    "; absence-claimed=no")
           << row("Content-equivalent persistence rewrites",
                    std::to_string(contentEquivalentPersistence_.size()) +
                    " active; informational; no triage-score penalty")
           << row("Package verification", persistence_.packageBackend +
                    "; verified=" + std::to_string(packageCounts.verified) +
                    "; mismatches=" + std::to_string(packageCounts.mismatches) +
                    "; missing/unreadable=" + std::to_string(packageCounts.missing) +
                    "; owned-unverified=" + std::to_string(packageCounts.ownedUnverified) +
                    "; unowned=" + std::to_string(packageCounts.unowned) +
                    "; unknown=" + std::to_string(packageCounts.unknown))
           << row("Package alarm semantics",
                    "Only mismatch and missing/unreadable are checksum failures; "
                    "owned-unverified and unowned are coverage states")
           << row("Triage signal score model",
                    "Highest active severity per finding category; repeated files do not multiply the penalty; not a host-cleanliness probability")
           << row("Live evidence window", std::to_string(evidenceChain_.size()) +
                    " records; evicted=" + std::to_string(evidenceChain_.droppedRecords()))
           << row("Report evidence bundle", archiveCheckpointReady
                    ? ("segmented full-session replay; records=" +
                       std::to_string(observationArchive_.health().records) +
                       "; segment bound=" + std::to_string(kReportEvidenceSegmentRecords) +
                       (options_.evidencePrivateKeyPath.empty()
                            ? "; signing not requested"
                            : "; Ed25519 signing requested; final signature status is authoritative only in the Evidence index"))
                    : "archive replay unavailable; bounded legacy sidecar fallback")
           << row("Full-session archive", options_.archiveEnabled
                    ? (observationArchive_.health().sessionDirectory.empty()
                        ? "enabled but unavailable"
                        : observationArchive_.health().sessionDirectory)
                    : "disabled")
           << row("Archive records/segments", std::to_string(observationArchive_.health().records) +
                    "/" + std::to_string(observationArchive_.health().segments +
                        (observationArchive_.health().currentSegmentRecords > 0U ? 1U : 0U)))
           << row("Archive storage", "gzip; uncompressed=" +
                    std::to_string(observationArchive_.health().uncompressedBytes) +
                    " bytes; closed compressed=" +
                    std::to_string(observationArchive_.health().compressedBytes) + " bytes")
           << row("Archive health", observationArchive_.health().lastError.empty()
                    ? "active; write failures=" +
                        std::to_string(observationArchive_.health().writeFailures)
                    : observationArchive_.health().lastError)
           << row("Archive manifest", observationArchive_.manifestPath().empty()
                    ? "n/a" : observationArchive_.manifestPath())
           << row("Report retention view", std::to_string(reportObservations.size()) +
                    " selected rows: priority history plus up to " +
                    std::to_string(options_.reportRecentObservationRows) +
                    " recent non-duplicate rows; priority rows trimmed=" +
                    std::to_string(priorityObservationsTrimmed_))
           << row("Configuration", options_.configLoaded ? options_.configPath : "built-in defaults")
           << row("Baseline runtime state", baselineRuntimeLabel())
           << row("Baseline path", options_.baselinePath.empty() ? "not configured" : options_.baselinePath)
           << row("Baseline validation", baselineStatus_.message)
           << row("Baseline schema", baselineStatus_.metadata
                    ? std::to_string(baselineStatus_.metadata->schemaVersion) : "ephemeral")
           << row("Signed persistence policy", signedPersistencePolicy_ ? "yes" : "no")
           << row("Approved persistence entries", std::to_string(baseline_.persistenceEntries.size()))
           << row("Approved package policy entries", std::to_string(baseline_.packageIntegrity.size()))
           << row("Baseline UUID", baselineStatus_.metadata ? baselineStatus_.metadata->uuid : "n/a")
           << row("Baseline created", baselineStatus_.metadata
                    ? formatUnixMilliseconds(baselineStatus_.metadata->createdAtUnixMs) : "n/a")
           << row("Baseline approved", baselineStatus_.metadata && baselineStatus_.metadata->approvedAtUnixMs
                    ? formatUnixMilliseconds(*baselineStatus_.metadata->approvedAtUnixMs) : "n/a")
           << row("Baseline signer key ID", baselineStatus_.keyId.empty() ? "n/a" : baselineStatus_.keyId)
           << row("Calibration", persistentBaselineActive_ ? "skipped; signed baseline loaded"
                    : std::to_string(options_.calibrationSeconds) + " seconds")
           << row("Scan intervals", "process=" + std::to_string(options_.processScanMs) +
                                    "ms, sockets=" + std::to_string(options_.socketScanMs) +
                                    "ms, integrity=" + std::to_string(options_.integrityScanMs) +
                                    "ms, mismatch=" + std::to_string(options_.mismatchScanMs) +
                                    "ms, metrics=" + std::to_string(options_.metricsScanMs) +
                                    "ms, process-events=" + std::to_string(options_.processEventPollMs) +
                                    "ms, network-events=" + std::to_string(options_.networkEventPollMs) + "ms")
           << row("Observation retention", std::to_string(options_.maxObservations) +
                                           " entries; trim " + std::to_string(options_.trimObservations) +
                                           "; lifetime trimmed=" + std::to_string(observationsTrimmed_))
           << row("Incident lifecycle", "active=" + std::to_string(activeIncidentCount()) +
                    "; retained=" + std::to_string(incidents_.size()) +
                    "; auto-resolve after " + std::to_string(options_.incidentResolveSeconds) +
                    " seconds without supporting state")
           << row("Persistence watches", std::to_string(lastWatcherHealth_.activeWatches) +
                                         "/" + std::to_string(lastWatcherHealth_.maximumWatches) +
                                         "; overflows=" + std::to_string(lastWatcherHealth_.queueOverflows) +
                                         "; rebuilds=" + std::to_string(lastWatcherHealth_.rebuilds) +
                                         "; add-failures=" + std::to_string(lastWatcherHealth_.addFailures) +
                                         (lastWatcherHealth_.truncated ? "; TRUNCATED" : ""))
           << row("Evidence rotation", options_.evidenceRotateSeconds > 0
                    ? (std::to_string(options_.evidenceRotateSeconds) + " seconds; segment=" +
                       std::to_string(evidenceChain_.segmentIndex()) + "; exported=" +
                       std::to_string(evidenceSegmentsWritten_))
                    : "disabled")
           << row("CPU", percent(metrics_.cpuPercent))
           << row("Memory", percent(metrics_.memoryPercent))
           << row("Root filesystem", percent(metrics_.diskPercent))
           << row("Load averages", loads())
           << row("Network", "IN " + humanBytes(metrics_.netInBytesPerSec) +
                              " / OUT " + humanBytes(metrics_.netOutBytesPerSec))
           << row("Processes", std::to_string(metrics_.processCount) + " total; " +
                               std::to_string(metrics_.rootProcessCount) + " root")
           << row("Sockets", std::to_string(metrics_.listenerCount) + " listening; " +
                             std::to_string(metrics_.establishedCount) + " established")
           << row("Network attribution", std::to_string(sockets_.attributed) + " attributed; " +
                                          std::to_string(sockets_.unattributed) + " unavailable; " +
                                          std::to_string(sockets_.multiOwner) + " shared/multi-owner")
           << row("Kernel state", std::to_string(metrics_.moduleCount) +
                                  " modules; taint=" + std::to_string(metrics_.kernelTaint))
           << "</tbody></table></div>";

    std::size_t effectReconciled = 0U;
    std::size_t effectGrace = 0U;
    std::size_t effectDebt = 0U;
    std::size_t effectSuspended = 0U;
    std::size_t effectStickyDebt = 0U;
    std::size_t effectSoftDebt = 0U;
    for (const auto& [obligationId, obligation] : effectObligations_) {
        (void)obligationId;
        switch (obligation.state) {
            case EffectObligationState::Reconciled: ++effectReconciled; break;
            case EffectObligationState::Grace: ++effectGrace; break;
            case EffectObligationState::UnresolvedDebt: ++effectDebt; break;
            case EffectObligationState::Suspended: ++effectSuspended; break;
        }
        if (obligation.debtActive && obligation.debtClass == EffectDebtClass::Sticky) ++effectStickyDebt;
        if (obligation.debtActive && obligation.debtClass == EffectDebtClass::Soft) ++effectSoftDebt;
    }

    output << "<div class=\"section\"><h2>Effect Obligation Ledger v1</h2>"
           << "<p class=\"note\">Model <code>" << htmlEscape(kEffectObligationLedgerModel)
           << "</code>, schema v" << kEffectObligationLedgerSchemaVersion
           << ". Security-relevant effects are represented as explanation obligations. "
           << "<code>unresolved-debt</code> means an observed effect remains unexplained after its domain-specific grace window; it is <b>not</b> a malware probability, guilt verdict, authorization decision, or automatic enforcement trigger. "
           << "<code>sticky</code> debt cannot disappear merely because the source relation disappears; an explicit explanation, remediation, or integrity re-establishment is required. "
           << "<code>soft</code> debt is also retained conservatively in v1 unless its source subsystem provides explicit healthy resolution. "
           << "Rescue 0.7.7 adds a separate <code>" << htmlEscape(kUnexpectedListenerEffectClass)
           << "</code> obligation for TCP listeners outside the approved runtime baseline; stable object/owner identity explains what is present but does not authorize or benignify unexpected exposure. "
           << "Rescue 0.7.8 adds <code>" << htmlEscape(kUnexpectedKernelModuleEffectClass)
           << "</code> for already-detected kernel modules outside the approved baseline. Module-load provenance remains explicitly unsupported, so resulting sticky debt records unexplained kernel state rather than malware probability, loader identity, intent, or authorization. "
           << "Rescue 0.7.9 adds <code>" << htmlEscape(kCriticalFileIntegrityEffectClass)
           << "</code> for selected HIGH-severity critical files already observed outside their approved fingerprint baseline. Causal writer attribution remains explicitly unsupported, so sticky debt records unexplained integrity drift rather than writer identity, malware probability, intent, or authorization. "
           << "Bounded-negative-claim state is context/closure evidence and never launders existing debt.</p>"
           << "<p>Current/retained obligations: <b>" << effectObligations_.size() << "</b>; reconciled="
           << effectReconciled << "; grace=" << effectGrace << "; unresolved-debt=" << effectDebt
           << " (sticky=" << effectStickyDebt << ", soft=" << effectSoftDebt << "); suspended="
           << effectSuspended << "; transition records=" << effectObligationTransitions_
           << "; debt transitions=" << effectObligationDebtTransitions_
           << "; resolutions=" << effectObligationResolutionTransitions_
           << "; bounded omissions=" << effectObligationOmitted_ << ". "
           << "interpretation=<code>" << htmlEscape(kEffectDebtInterpretation)
           << "</code>; <code>malware_probability=not_claimed</code>; <code>entity_guilt=not_claimed</code>; "
           << "<code>authorization_state=not_implemented</code>; <code>automatic_enforcement=none</code>.</p>"
           << "<table><thead><tr><th>Domain / obligation</th><th>State</th><th>Principal</th><th>Effect</th><th>Evidence facets</th><th>Reason</th></tr></thead><tbody>";
    if (effectObligations_.empty()) {
        output << "<tr><td colspan=\"6\" class=\"ok\">No current or retained effect obligations are present.</td></tr>";
    } else {
        constexpr std::size_t kMaximumEffectRows = 256U;
        std::size_t emitted = 0U;
        for (const auto& [obligationId, obligation] : effectObligations_) {
            (void)obligationId;
            if (emitted >= kMaximumEffectRows) break;
            const bool debt = obligation.state == EffectObligationState::UnresolvedDebt;
            const bool suspended = obligation.state == EffectObligationState::Suspended;
            const bool grace = obligation.state == EffectObligationState::Grace;
            output << "<tr><td><b>" << htmlEscape(obligation.domain) << "</b><br><code>"
                   << htmlEscape(obligation.obligationId) << "</code><br><code>effect_class="
                   << htmlEscape(obligation.effectClass) << "</code></td><td class=\""
                   << (debt ? "medium" : ((suspended || grace) ? "low" : "ok")) << "\">"
                   << htmlEscape(effectObligationStateName(obligation.state))
                   << "<br><code>debt=" << (obligation.debtActive ? "true" : "false")
                   << ";class=" << htmlEscape(effectDebtClassName(obligation.debtClass))
                   << ";current=" << (obligation.current ? "true" : "false") << "</code><br><code>"
                   << obligation.firstObservedUnixMs << ".." << obligation.lastObservedUnixMs
                   << ";grace_deadline=" << obligation.graceDeadlineUnixMs << "</code></td><td><code>"
                   << htmlEscape(obligation.principal) << "</code></td><td>"
                   << htmlEscape(obligation.effect) << "</td><td>";
            for (const auto& facet : obligation.facets) {
                output << "<code>" << htmlEscape(facet.id) << "="
                       << htmlEscape(effectObligationFacetStateName(facet.state))
                       << (facet.required ? ";required" : ";context") << "</code><br>"
                       << htmlEscape(facet.reason) << "<br>";
            }
            output << "</td><td>" << htmlEscape(obligation.reason) << "</td></tr>";
            ++emitted;
        }
        if (effectObligations_.size() > emitted) {
            output << "<tr><td colspan=\"6\" class=\"warn\">Additional effect-obligation rows omitted from HTML display; "
                   << (effectObligations_.size() - emitted)
                   << " row(s) remain represented by archived transition records/current counters.</td></tr>";
        }
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Bounded Negative Claim Envelope v1</h2>"
           << "<p class=\"note\">Model <code>" << htmlEscape(kBoundedNegativeClaimEnvelopeModel)
           << "</code>, schema v" << kBoundedNegativeClaimEnvelopeSchemaVersion
           << ". A negative claim exists only when every <b>required</b> prerequisite for that exact claim/window is satisfied and no positive evidence exists in the window. "
           << "<code>admissible-absence</code> means bounded absence under the listed envelope; it is <b>not</b> a probability that the host is clean. "
           << "<code>suspended</code> means observation quality is insufficient for the negative claim and does not increase entity suspicion. "
           << "<code>evidence-present</code> means positive evidence exists, so no negative claim is made. Context-only facets are displayed but cannot silently green or block the claim.</p>"
           << "<p>Transition records: <b>" << boundedNegativeClaimTransitions_ << "</b>; "
           << "interpretation=<code>" << htmlEscape(kBoundedNegativeClaimInterpretation)
           << "</code>; <code>host_cleanliness_probability=not_claimed</code>; "
           << "positive-evidence count=<code>"
           << htmlEscape(kBoundedNegativeClaimPositiveEvidenceCountInterpretation)
           << "</code>.</p>"
           << "<table><thead><tr><th>Claim</th><th>Disposition</th><th>Window</th><th>Positive evidence</th><th>Prerequisite facets</th><th>Reason</th></tr></thead><tbody>";
    if (boundedNegativeClaims_.empty()) {
        output << "<tr><td colspan=\"6\" class=\"warn\">No bounded negative claim envelopes are currently available.</td></tr>";
    } else {
        for (const auto& envelope : boundedNegativeClaims_) {
            const bool admitted = envelope.disposition == BoundedNegativeClaimDisposition::AdmissibleAbsence;
            const bool evidence = envelope.disposition == BoundedNegativeClaimDisposition::EvidencePresent;
            output << "<tr><td><code>" << htmlEscape(envelope.claimId) << "</code><br>"
                   << htmlEscape(envelope.claim) << "</td><td class=\""
                   << (admitted ? "ok" : (evidence ? "medium" : "low")) << "\">"
                   << htmlEscape(boundedNegativeClaimDispositionName(envelope.disposition))
                   << "<br><code>negative_claim_admissible="
                   << (envelope.negativeClaimAdmissible ? "true" : "false") << "</code></td><td><code>"
                   << envelope.windowStartUnixMs << ".." << envelope.windowEndUnixMs
                   << "</code></td><td>" << envelope.positiveEvidenceCount << "</td><td>";
            for (const auto& facet : envelope.facets) {
                output << "<code>" << htmlEscape(facet.id) << "="
                       << htmlEscape(boundedNegativeClaimFacetStateName(facet.state))
                       << (facet.required ? ";required" : ";context") << "</code><br>"
                       << htmlEscape(facet.reason) << "<br>";
            }
            output << "</td><td>" << htmlEscape(envelope.reason) << "</td></tr>";
        }
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Persistence Surface Coverage Ledger v1</h2>"
           << "<p class=\"note\">Model <code>" << htmlEscape(kPersistenceSurfaceCoverageModel)
           << "</code>. Coverage states describe whether configured persistence surfaces were actually "
           << "observable under the current inventory and event-watch witnesses. <b>They are not a claim "
           << "that persistence is absent.</b> <code>supported</code> means the exact configured surface is "
           << "understood by this scanner but its path is absent on this host. Permission failures, bounds, "
           << "unsupported semantics and other errors remain explicit.</p>"
           << "<table><thead><tr><th>State</th><th>Plane/category</th><th>Surface</th>"
           << "<th>Observed/errors</th><th>Reason</th></tr></thead><tbody>";
    if (persistenceSurfaceCoverage_.records.empty()) {
        output << "<tr><td colspan=\"5\" class=\"warn\">No persistence surface coverage records were retained.</td></tr>";
    } else {
        constexpr std::size_t kMaximumCoverageRows = 256U;
        std::size_t emitted = 0U;
        for (const auto& record : persistenceSurfaceCoverage_.records) {
            if (emitted >= kMaximumCoverageRows) break;
            const bool limited = record.state == PersistenceSurfaceCoverageState::Inaccessible ||
                record.state == PersistenceSurfaceCoverageState::Unsupported ||
                record.state == PersistenceSurfaceCoverageState::Bounded ||
                record.state == PersistenceSurfaceCoverageState::Indeterminate;
            output << "<tr><td class=\"" << (limited ? "warn" : "ok") << "\">"
                   << htmlEscape(persistenceSurfaceCoverageStateName(record.state)) << "</td><td>"
                   << htmlEscape(record.category) << "</td><td><code>" << htmlEscape(record.path)
                   << "</code></td><td>" << record.entriesObserved << " / " << record.errorsObserved
                   << "</td><td>" << htmlEscape(record.reason) << "</td></tr>";
            ++emitted;
        }
        if (persistenceSurfaceCoverage_.records.size() > emitted) {
            output << "<tr><td colspan=\"5\" class=\"warn\">Additional coverage rows omitted from HTML display; "
                   << (persistenceSurfaceCoverage_.records.size() - emitted)
                   << " row(s) remain represented by the archived checkpoint/records.</td></tr>";
        }
    }
    output << "</tbody></table><p>Inventory coverage complete: <b>"
           << (persistenceSurfaceCoverage_.inventoryCoverageComplete ? "yes" : "no")
           << "</b>; event-watch coverage complete: <b>"
           << (persistenceSurfaceCoverage_.watcherCoverageComplete ? "yes" : "no")
           << "</b>; combined negative-claim prerequisites complete: <b>"
           << (persistenceSurfaceCoverage_.negativeClaimComplete ? "yes" : "no")
           << "</b>. RESCUE still records <code>persistence_absence_claimed=false</code>.</p></div>";

    output << "<div class=\"section\"><h2>RIVET Stable Accounting-Scope Delta Binding v1</h2>"
           << "<p class=\"note\">Model <code>" << htmlEscape(kResourceMeterInventoryModel)
           << "</code>, schema v" << kResourceMeterInventorySchemaVersion
           << ". This phase retains bounded meter inventory/deltas plus exact cgroup principal-set witnesses, and now classifies whether a cgroup meter delta window had the <b>same exact membership set at both endpoints</b>. "
           << "A <code>stable-exact</code> binding means the shared cgroup-scope delta may be associated with that unchanged membership set for the window. It does <b>not</b> divide the delta among individual processes or prove which principal caused which resource effect. "
           << "Membership changes, unavailable endpoint attribution, empty membership, global meters and non-comparable windows remain explicit states. Monotonic regressions remain <code>reset-or-wrap</code> evidence. <b>It still does not perform per-principal allocation, cross-meter reconciliation, unexplained residual scoring, BPF semantic attribution, malware classification, or accounting-trust scoring.</b></p>"
           << "<p>Sample timestamp: <code>" << resourceMeters_.sampledUnixMs
           << "</code> ms since Unix epoch; freshness=<b>" << htmlEscape(resourceMeterFreshness)
           << "</b>; records=" << resourceMeters_.records.size()
           << "; omitted=" << resourceMeters_.omittedRecords
           << "; assessment complete=<b>" << (resourceMeters_.assessmentComplete ? "yes" : "no")
           << "</b>; coverage transitions=" << resourceMeterCoverageTransitions_
           << "; delta windows=" << resourceMeterDeltaWindows_
           << "; current delta window=" << resourceMeters_.deltaWindowMs << " ms"
           << "; compared values=" << resourceMeters_.deltaValuesCompared
           << "; reset-or-wrap=" << resourceMeters_.resetOrWrapValues
           << "; gauge changes=" << resourceMeters_.gaugeChanges
           << "; delta omitted=" << resourceMeters_.deltaOmittedValues
           << "; principal sets=" << resourceMeters_.principalSets.size()
           << "; principal sets omitted=" << resourceMeters_.omittedPrincipalSets
           << "; exact=" << resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Exact)
           << "; no-live=" << resourceMeterAttributionCount(ResourceMeterPrincipalSetState::NoLivePrincipals)
           << "; inaccessible=" << resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Inaccessible)
           << "; unsupported=" << resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Unsupported)
           << "; bounded=" << resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Bounded)
           << "; indeterminate=" << resourceMeterAttributionCount(ResourceMeterPrincipalSetState::Indeterminate)
           << "; attribution complete=<b>" << (resourceMeters_.attributionAssessmentComplete ? "yes" : "no") << "</b>"
           << "; attribution transitions=" << resourceMeterAttributionTransitions_
           << "; stable-scope=" << resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::StableExact)
           << "; no-live-both=" << resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds)
           << "; membership-changed=" << resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::PrincipalSetChanged)
           << "; attribution-unavailable=" << resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::AttributionUnavailable)
           << "; not-applicable=" << resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::NotApplicable)
           << "; not-comparable=" << resourceMeterScopeBindingCount(ResourceMeterScopeDeltaBindingState::NotComparable)
           << ". <code>stable_scope_delta_binding=membership-at-both-endpoints-only</code>; "
           << "<code>per_principal_delta_allocation=not_implemented</code>; "
           << "<code>quantitative_resource_allocation=not_implemented</code>; "
           << "<code>resource_causality=not_claimed</code>; "
           << "<code>semantic_bpf_attribution=not_implemented</code>; "
           << "<code>resource_reconciliation=not_implemented</code>; "
           << "<code>residual_calculation=not_implemented</code>; "
           << "<code>malware_classification=not_implemented</code>; "
           << "<code>accounting_trust=not_implemented</code>.</p>"
           << "<h3>Cgroup principal-set attribution coverage</h3>"
           << "<table><thead><tr><th>Principal set</th><th>Cgroup</th><th>State</th><th>Exact principals</th><th>Reason</th></tr></thead><tbody>";
    if (resourceMeters_.principalSets.empty()) {
        output << "<tr><td colspan=\"5\" class=\"warn\">No cgroup principal-set attribution records were retained.</td></tr>";
    } else {
        for (const auto& set : resourceMeters_.principalSets) {
            const bool limited = set.state == ResourceMeterPrincipalSetState::Inaccessible ||
                set.state == ResourceMeterPrincipalSetState::Unsupported ||
                set.state == ResourceMeterPrincipalSetState::Bounded ||
                set.state == ResourceMeterPrincipalSetState::Indeterminate;
            std::ostringstream principals;
            constexpr std::size_t kMaximumDisplayedPrincipals = 32U;
            std::size_t displayed = 0U;
            for (const auto& principal : set.principals) {
                if (displayed >= kMaximumDisplayedPrincipals) break;
                if (displayed != 0U) principals << "<br>";
                principals << "PID " << principal.pid << " / start=" << principal.startTimeTicks
                           << " / UID " << principal.uid << " / " << htmlEscape(principal.processName);
                if (!principal.executable.empty()) principals << "<br><code>" << htmlEscape(principal.executable) << "</code>";
                ++displayed;
            }
            if (displayed == 0U) principals << "&mdash;";
            if (set.principals.size() > displayed) {
                principals << "<br><span class=\"note\">+" << (set.principals.size() - displayed)
                           << " additional exact principal(s) omitted from HTML display</span>";
            }
            output << "<tr><td><code>" << htmlEscape(set.id) << "</code></td><td><code>"
                   << htmlEscape(set.cgroup) << "</code></td><td class=\"" << (limited ? "warn" : "ok") << "\">"
                   << htmlEscape(resourceMeterPrincipalSetStateName(set.state)) << "</td><td>"
                   << principals.str() << "<br><span class=\"note\">omitted=" << set.omittedPrincipals
                   << "; unresolved=" << set.unresolvedMembers << "</span></td><td>"
                   << htmlEscape(set.reason) << "<br><code>" << htmlEscape(set.source) << "</code></td></tr>";
        }
    }
    output << "</tbody></table><h3>Meter inventory and bounded deltas</h3>"
           << "<table><thead><tr><th>Meter</th><th>Family/domain</th><th>Coverage</th><th>Principal set</th>"
           << "<th>Scope-delta binding</th><th>Source</th><th>Sample values</th><th>Delta window</th><th>Reason</th></tr></thead><tbody>";
    if (resourceMeters_.records.empty()) {
        output << "<tr><td colspan=\"9\" class=\"warn\">No resource-meter inventory records were retained.</td></tr>";
    } else {
        constexpr std::size_t kMaximumMeterRows = 256U;
        std::size_t emittedMeters = 0U;
        for (const auto& record : resourceMeters_.records) {
            if (emittedMeters >= kMaximumMeterRows) break;
            const bool limited = record.state == ResourceMeterCoverageState::Inaccessible ||
                record.state == ResourceMeterCoverageState::Bounded ||
                record.state == ResourceMeterCoverageState::Indeterminate;
            std::ostringstream sampleValues;
            bool firstValue = true;
            for (const auto& [key, value] : record.values) {
                if (!firstValue) sampleValues << "<br>";
                sampleValues << htmlEscape(key) << '=' << value;
                firstValue = false;
            }
            if (firstValue) sampleValues << "&mdash;";
            std::ostringstream deltaValues;
            bool firstDelta = true;
            for (const auto& delta : record.deltas) {
                if (!firstDelta) deltaValues << "<br>";
                deltaValues << htmlEscape(delta.key) << '='
                            << htmlEscape(resourceMeterDeltaStateName(delta.state));
                if (delta.state != ResourceMeterDeltaState::NotComparable &&
                    delta.state != ResourceMeterDeltaState::ResetOrWrap) {
                    deltaValues << " (" << delta.magnitude << ')';
                }
                firstDelta = false;
            }
            if (firstDelta) deltaValues << "&mdash;";
            output << "<tr><td><code>" << htmlEscape(record.id) << "</code></td><td>"
                   << htmlEscape(record.family) << "<br>" << htmlEscape(record.domain)
                   << "</td><td class=\"" << (limited ? "warn" : "ok") << "\">"
                   << htmlEscape(resourceMeterCoverageStateName(record.state))
                   << "</td><td>" << (record.principalSetId.empty() ? "&mdash;" : ("<code>" + htmlEscape(record.principalSetId) + "</code>"))
                   << "</td><td><b>" << htmlEscape(resourceMeterScopeDeltaBindingStateName(record.scopeDeltaBindingState)) << "</b>"
                   << "<br><span class=\"note\">prev=" << record.previousPrincipalCount
                   << "; current=" << record.currentPrincipalCount << "</span><br>"
                   << htmlEscape(record.scopeDeltaBindingReason)
                   << (record.scopeDeltaBindingPrincipalSetId.empty() ? "" : ("<br><code>bound=" + htmlEscape(record.scopeDeltaBindingPrincipalSetId) + "</code>"))
                   << "</td><td><code>" << htmlEscape(record.source) << "</code></td><td>"
                   << sampleValues.str() << "</td><td>" << deltaValues.str()
                   << "</td><td>" << htmlEscape(record.reason) << "</td></tr>";
            ++emittedMeters;
        }
        if (resourceMeters_.records.size() > emittedMeters) {
            output << "<tr><td colspan=\"9\" class=\"warn\">Additional meter rows omitted from HTML display; "
                   << (resourceMeters_.records.size() - emittedMeters)
                   << " row(s) remain represented by archived meter checkpoint records.</td></tr>";
        }
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Persistence watcher diagnostics</h2>"
           << "<table><thead><tr><th>Path</th><th>Error</th><th>Occurrences</th><th>Last seen</th></tr></thead><tbody>";
    const auto watchFailures = watcher_.failureDetails();
    if (watchFailures.empty()) {
        output << "<tr><td colspan=\"4\" class=\"ok\">No recorded watch-install failures.</td></tr>";
    } else {
        for (const auto& failure : watchFailures) {
            output << "<tr><td><code>" << htmlEscape(failure.path) << "</code></td><td>errno "
                   << failure.errorNumber << ": " << htmlEscape(failure.errorMessage)
                   << "</td><td>" << failure.occurrences << "</td><td>"
                   << htmlEscape(timeString(failure.lastSeen, "%Y-%m-%d %H:%M:%S"))
                   << "</td></tr>";
        }
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Baseline and current inventory</h2><div class=\"grid\">"
           << inventoryCard("Listening sockets", baseline_.listeners.size(), sockets_.listeners.size())
           << inventoryCard("Kernel modules", baseline_.modules.size(), modules_.size())
           << inventoryCard("Mounts", baseline_.mounts.size(), mounts_.size())
           << inventoryCard("Known executable paths", baseline_.processExecutables.size(),
                            processExecutableCount())
           << "</div></div>";

    output << "<div class=\"section\"><h2>Executable identity continuity</h2>"
           << "<p class=\"note\">Bounded point-in-time continuity witness for exact PID + start-time identity. "
           << "The collector's <code>/proc/&lt;pid&gt;/exe</code> target and <code>/proc/&lt;pid&gt;/maps</code> "
           << "object are corroborating procfs representations, not independent roots of truth. The current "
           << "filesystem pathname is a separate state witness. A coherent state is context, not proof that the "
           << "kernel is uncompromised; indeterminate means visibility was insufficient. Path replacement/missing "
           << "states are evidence-bearing transitions, not automatic malware verdicts.</p>"
           << "<p><span class=\"pill\">Evaluated " << executableIdentity_.processesEvaluated
           << "</span><span class=\"pill\">Coherent " << executableIdentity_.coherent
           << "</span><span class=\"pill\">Path replaced " << executableIdentity_.pathReplaced
           << "</span><span class=\"pill\">Path missing " << executableIdentity_.pathMissing
           << "</span><span class=\"pill\">Mapping conflict " << executableIdentity_.mappingConflict
           << "</span><span class=\"pill\">Indeterminate " << executableIdentity_.indeterminate
           << "</span></p>"
           << "<table><thead><tr><th>PID / identity</th><th>Process</th><th>State</th>"
           << "<th>Executable path</th><th>Mapped object</th><th>Current path object</th><th>Reason</th>"
           << "</tr></thead><tbody>";
    std::size_t continuityRows = 0U;
    constexpr std::size_t kMaximumContinuityRows = 250U;
    for (const auto& [key, witness] : executableIdentity_.witnesses) {
        (void)key;
        if (witness.state == ExecutableIdentityState::Coherent) continue;
        if (continuityRows >= kMaximumContinuityRows) break;
        output << "<tr><td>PID " << witness.pid << "<br>start_ticks="
               << witness.startTimeTicks << "</td><td>" << htmlEscape(witness.processName)
               << "</td><td>" << htmlEscape(executableIdentityStateName(witness.state))
               << "</td><td><code>" << htmlEscape(witness.executablePath)
               << "</code></td><td><code>"
               << (witness.mappingObjectObserved
                       ? htmlEscape(fileObjectIdentityLabel(witness.mappingObject)) : "unavailable")
               << "</code></td><td><code>"
               << (witness.currentPathObserved
                       ? htmlEscape(fileObjectIdentityLabel(witness.currentPathObject))
                       : (witness.currentPathMissing ? "missing" : "unavailable"))
               << "</code></td><td>" << htmlEscape(witness.reason) << "</td></tr>";
        ++continuityRows;
    }
    if (continuityRows == 0U) {
        output << "<tr><td colspan=\"7\" class=\"note\">No non-coherent or indeterminate executable identity states retained in the current bounded snapshot.</td></tr>";
    }
    output << "</tbody></table>";
    const std::size_t nonCoherentRows = executableIdentity_.pathReplaced +
        executableIdentity_.pathMissing + executableIdentity_.mappingConflict +
        executableIdentity_.indeterminate;
    if (nonCoherentRows > continuityRows) {
        output << "<p class=\"note\">Table truncated after " << continuityRows << " of "
               << nonCoherentRows << " non-coherent/indeterminate states.</p>";
    }
    if (executableIdentity_.truncated > 0U) {
        output << "<p class=\"medium\">Executable identity evaluation reached its process bound; "
               << executableIdentity_.truncated << " process identities were not evaluated.</p>";
    }
    output << "</div>";

    output << "<div class=\"section\"><h2>Temporal Consistency Graph v1</h2>"
           << "<p class=\"note\">Bounded evidence-linked graph model <code>"
           << htmlEscape(kTemporalConsistencyGraphModel) << "</code>. The first invariant <code>"
           << htmlEscape(kExecutableObjectSeamInvariant)
           << "</code> asks whether one exact PID + start-time identity, its retained executable object, "
           << "and the object currently named by its executable pathname form one consistent relationship. "
           << "The /proc/&lt;pid&gt;/exe and /proc/&lt;pid&gt;/maps edges are corroborating procfs representations, "
           << "not independent roots of truth; filesystem stat is a separate current-state view under the same "
           << "in-guest/kernel trust ceiling. A seam is consistency evidence, not a malware verdict.</p>"
           << "<p><span class=\"pill\">Identities " << temporalGraph_.identitiesEvaluated
           << "</span><span class=\"pill\">Nodes " << temporalGraph_.nodes.size()
           << "</span><span class=\"pill\">Edges " << temporalGraph_.edges.size()
           << "</span><span class=\"pill\">Coherent " << temporalGraph_.coherent
           << "</span><span class=\"pill\">Positive seams " << temporalGraph_.positiveSeams
           << "</span><span class=\"pill\">Indeterminate " << temporalGraph_.indeterminate
           << "</span><span class=\"pill\">Transitions " << temporalGraphTransitions_
           << "</span></p>"
           << "<p class=\"note\">Seam breakdown: object-divergence="
           << temporalGraph_.objectDivergence << "; path-missing=" << temporalGraph_.pathMissing
           << "; mapping-conflict=" << temporalGraph_.mappingConflict
           << "; bounded-omitted=" << temporalGraph_.boundedOmitted << ".</p>"
           << "<table><thead><tr><th>PID / identity</th><th>Process</th><th>Invariant state</th>"
           << "<th>Executable path</th><th>Mapped object(s)</th><th>Current path object</th>"
           << "<th>Reason</th></tr></thead><tbody>";
    std::size_t graphRows = 0U;
    constexpr std::size_t kMaximumGraphRows = 250U;
    for (const auto& entry : temporalGraph_.seams) {
        const ExecutableObjectSeam& seam = entry.second;
        if (seam.state == ExecutableObjectSeamState::Coherent) continue;
        if (graphRows >= kMaximumGraphRows) break;
        std::string mapped;
        for (const auto& object : seam.mappedObjects) {
            if (!mapped.empty()) mapped += ", ";
            mapped += object;
        }
        if (mapped.empty()) mapped = "unavailable";
        output << "<tr><td>PID " << seam.pid << "<br>start_ticks=" << seam.startTimeTicks
               << "</td><td>" << htmlEscape(seam.processName)
               << "</td><td>" << htmlEscape(executableObjectSeamStateName(seam.state))
               << "</td><td><code>" << htmlEscape(seam.executablePath)
               << "</code></td><td><code>" << htmlEscape(mapped)
               << "</code></td><td><code>" << htmlEscape(seam.currentPathObject)
               << "</code></td><td>" << htmlEscape(seam.reason) << "</td></tr>";
        ++graphRows;
    }
    if (graphRows == 0U) {
        output << "<tr><td colspan=\"7\" class=\"note\">No positive or indeterminate executable-object seam states retained in the current bounded graph snapshot.</td></tr>";
    }
    const std::size_t graphNonCoherent = temporalGraph_.positiveSeams + temporalGraph_.indeterminate;
    if (graphNonCoherent > graphRows) {
        output << "<tr><td colspan=\"7\" class=\"note\">Graph table truncated after "
               << graphRows << " of " << graphNonCoherent
               << " positive/indeterminate invariant states.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Temporal transition records are archived only when an exact identity enters, changes, resolves, or becomes indeterminate after a positive seam. Report generation also emits one bounded graph checkpoint so healthy watches can preserve aggregate graph coverage without per-process coherent-event flooding.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Executable-Memory Provenance Continuity v1</h2>"
           << "<p class=\"note\">Bounded model <code>"
           << htmlEscape(kExecutableMemoryProvenanceModel) << "</code>, invariant <code>"
           << htmlEscape(kSuspiciousExecutableMemoryPrincipalInvariant)
           << "</code>. The relation set includes retained non-JIT writable+executable mappings, executable memfd mappings, and deleted executable mappings bound to exact PID/start-time identities. Explicit expected-JIT W+X remains outside the suspicious relation set. The invariant asks whether suspicious executable memory remains attached to a principal whose executable-object continuity is coherent. It does not prove allocation origin, does not declare libffi/GLib/Python context benign, and does not suppress or downgrade the underlying W+X finding.</p>"
           << "<p><span class=\"pill\">Relations " << executableMemoryProvenance_.relationsEvaluated
           << "</span><span class=\"pill\">Coherent " << executableMemoryProvenance_.coherent
           << "</span><span class=\"pill\">Principal divergence "
           << executableMemoryProvenance_.principalDivergence
           << "</span><span class=\"pill\">Indeterminate "
           << executableMemoryProvenance_.indeterminate
           << "</span><span class=\"pill\">Suspicious mappings "
           << executableMemoryProvenance_.suspiciousMappings
           << "</span><span class=\"pill\">Expected JIT excluded "
           << executableMemoryProvenance_.expectedJitExcluded
           << "</span><span class=\"pill\">Plausible FFI context "
           << executableMemoryProvenance_.plausibleFfiContext
           << "</span><span class=\"pill\">Transitions "
           << executableMemoryProvenanceTransitions_ << "</span></p>"
           << "<p class=\"note\">Global executable-memory inventory complete="
           << (executableMemoryProvenance_.memoryCoverageComplete ? "true" : "false")
           << "; bounded omissions=" << executableMemoryProvenance_.boundedOmitted
           << "; positive principal-divergence transitions="
           << executableMemoryProvenancePositiveTransitions_
           << ". Interpretation: <code>provenance_coherence_evidence_not_benignity_verdict</code>; runtime context: <code>context_only_not_allocation_origin_proof</code>.</p>"
           << "<table><thead><tr><th>Exact process identity</th><th>Suspicious memory</th>"
           << "<th>Runtime context</th><th>Executable identity</th><th>Provenance state</th>"
           << "<th>Reason</th></tr></thead><tbody>";
    std::size_t memoryProvenanceRows = 0U;
    constexpr std::size_t kMaximumMemoryProvenanceRows = 250U;
    for (const auto& [key, relation] : executableMemoryProvenance_.relations) {
        (void)key;
        if (memoryProvenanceRows >= kMaximumMemoryProvenanceRows) break;
        std::string runtimeContext = relation.plausibleFfiTrampolineContext
            ? "libffi + GLib/Python: plausible trampoline context (origin unproven)"
            : "not attributed";
        output << "<tr><td>PID " << relation.pid << "<br>start_ticks="
               << relation.startTimeTicks << "<br><code>" << htmlEscape(relation.executable)
               << "</code></td><td>non-JIT W+X=" << relation.nonJitWritableExecutable
               << "; deleted=" << relation.deletedExecutable
               << "; memfd=" << relation.memfdExecutable
               << "; total=" << relation.suspiciousMappings
               << "</td><td>" << htmlEscape(runtimeContext)
               << "</td><td>" << htmlEscape(executableIdentityStateName(relation.executableIdentityState))
               << "</td><td>" << htmlEscape(executableMemoryProvenanceStateName(relation.state))
               << "</td><td>" << htmlEscape(relation.reason) << "</td></tr>";
        ++memoryProvenanceRows;
    }
    if (memoryProvenanceRows == 0U) {
        output << "<tr><td colspan=\"6\" class=\"note\">No suspicious executable-memory provenance relations retained in the current bounded snapshot.</td></tr>";
    }
    if (executableMemoryProvenance_.relationsEvaluated > memoryProvenanceRows) {
        output << "<tr><td colspan=\"6\" class=\"note\">Table truncated after "
               << memoryProvenanceRows << " of " << executableMemoryProvenance_.relationsEvaluated
               << " relations.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Ordinary first observation of a coherent suspicious-memory relation does not flood the archive. Transition evidence is emitted when an existing coherent relation changes mapping/runtime context, enters/changes/resolves principal divergence, becomes indeterminate, or a positive relation ends without an observed coherent resolution. Every operator report emits one aggregate checkpoint before Evidence sealing.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Execution Provenance Epoch v1</h2>"
           << "<p class=\"note\">Bounded model <code>"
           << htmlEscape(kExecutionProvenanceEpochModel) << "</code>, invariant <code>"
           << htmlEscape(kExactPrincipalProvenanceEpochInvariant)
           << "</code>. Each exact boot-scoped PID/start-time principal receives a watch-local provenance epoch ID. The epoch rotates whenever an observed defining provenance component changes or when required coverage becomes degraded/indeterminate and again when evidence is re-established. Defining observed components are UID, cgroup, network namespace, tracer state, Executable Identity Continuity, and any retained suspicious executable-memory provenance relation. This is a binding primitive for future SICAR authorization; it is not authorization, trust, causality, or complete process history.</p>"
           << "<p><span class=\"pill\">Relations " << executionProvenanceEpoch_.relationsEvaluated
           << "</span><span class=\"pill\">Bound " << executionProvenanceEpoch_.bound
           << "</span><span class=\"pill\">Degraded " << executionProvenanceEpoch_.degraded
           << "</span><span class=\"pill\">Indeterminate " << executionProvenanceEpoch_.indeterminate
           << "</span><span class=\"pill\">Divergent " << executionProvenanceEpoch_.divergent
           << "</span><span class=\"pill\">Revised " << executionProvenanceEpoch_.revisedRelations
           << "</span><span class=\"pill\">Transitions " << executionProvenanceEpochTransitions_
           << "</span></p>"
           << "<p class=\"note\">Epoch binding: <code>boot-id+pid+start-time+epoch-id</code>. Interpretation: <code>observer_version_not_complete_process_history</code>. Authorization: <code>not_implemented</code>. No absence of suspicious executable memory is claimed merely because no current suspicious relation is retained.</p>"
           << "<table><thead><tr><th>Exact process identity</th><th>Epoch</th><th>State</th>"
           << "<th>Condition</th><th>Context</th><th>Principal evidence</th></tr></thead><tbody>";
    std::size_t provenanceEpochRows = 0U;
    constexpr std::size_t kMaximumProvenanceEpochRows = 250U;
    for (const auto& [key, record] : executionProvenanceEpoch_.relations) {
        (void)key;
        if (record.revision == 1U &&
            record.candidate.state == ExecutionProvenanceEpochState::Bound &&
            record.candidate.condition == ExecutionProvenanceCondition::Coherent) {
            continue;
        }
        if (provenanceEpochRows >= kMaximumProvenanceEpochRows) break;
        const auto& candidate = record.candidate;
        output << "<tr><td>PID " << candidate.pid << "<br>start_ticks="
               << candidate.startTimeTicks << "<br><code>" << htmlEscape(candidate.executable)
               << "</code></td><td>id=" << record.epochId << "<br>revision="
               << record.revision << "<br>observer-start-seq="
               << record.observerStartSequence << "</td><td>"
               << htmlEscape(executionProvenanceEpochStateName(candidate.state))
               << "</td><td>"
               << htmlEscape(executionProvenanceConditionName(candidate.condition))
               << "</td><td>uid=" << candidate.uid << "; tracer=" << candidate.tracerPid
               << "<br><code>" << htmlEscape(candidate.cgroup) << "</code><br><code>"
               << htmlEscape(candidate.networkNamespace) << "</code></td><td>exe="
               << htmlEscape(executableIdentityStateName(candidate.executableIdentityState))
               << "; suspicious-memory="
               << (candidate.memoryRelationObserved
                       ? executableMemoryProvenanceStateName(candidate.memoryProvenanceState)
                       : "not-observed")
               << "<br>memory coverage="
               << (candidate.memoryCoverageComplete ? "complete" : "degraded")
               << "<br>" << htmlEscape(candidate.reason) << "</td></tr>";
        ++provenanceEpochRows;
    }
    if (provenanceEpochRows == 0U) {
        output << "<tr><td colspan=\"6\" class=\"note\">All retained provenance epochs are first-revision, bound, and coherent in the current bounded snapshot.</td></tr>";
    }
    const std::size_t epochInteresting = executionProvenanceEpoch_.degraded +
        executionProvenanceEpoch_.indeterminate + executionProvenanceEpoch_.divergent +
        executionProvenanceEpoch_.revisedRelations;
    if (epochInteresting > provenanceEpochRows) {
        output << "<tr><td colspan=\"6\" class=\"note\">Table shows "
               << provenanceEpochRows << " of up to " << epochInteresting
               << " interesting/revised relation counts; overlapping categories are possible.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Ordinary first binding of a coherent epoch does not emit transition noise. Each operator report now archives one bounded per-principal <code>execution-provenance-epoch-relation-checkpoint-v1</code> row plus the aggregate checkpoint so Proof Capsule v3 can bind a historical claim only when one exact observed epoch covers the full claim interval. Epoch rotations remain archived as transitions. Process exit retires the in-memory epoch relation; exact PID/start-time identity prevents an exited principal from inheriting another process's epoch.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Sensor-to-Principal Continuity v1</h2>"
           << "<p class=\"note\">Observer-only bounded model <code>"
           << htmlEscape(kSensorPrincipalModel) << "</code>, invariant <code>"
           << htmlEscape(kPipeWireCapturePrincipalInvariant)
           << "</code>. RESCUE treats a PipeWire capture relation as active only when a capture-stream node is RUNNING and an associated link is ACTIVE to an audio/video source. Stable <code>object.serial</code> values identify the stream/source/link objects. Exact application binding requires protocol-set <code>pipewire.sec.pid</code>, stable /proc start-time ticks across graph synchronization, and reconciliation with RESCUE's exact process inventory before the current Execution Provenance Epoch is attached. Ordinary <code>application.process.id</code> remains context only. A coherent relation means the graph-to-principal-to-epoch evidence reconciles; it is not authorization, intent, benignity, or proof of media content.</p>"
           << "<p><span class=\"pill\">PipeWire backend "
           << (sensorPrincipal_.graphAvailable ? "available" : "unavailable")
           << "</span><span class=\"pill\">Graph "
           << (sensorPrincipal_.graphComplete ? "complete" : "incomplete")
           << "</span><span class=\"pill\">Active links "
           << sensorPrincipal_.activeCaptureLinksConsidered
           << "</span><span class=\"pill\">Relations " << sensorPrincipal_.relationsEvaluated
           << "</span><span class=\"pill\">Coherent " << sensorPrincipal_.coherent
           << "</span><span class=\"pill\">Principal unresolved "
           << sensorPrincipal_.principalUnresolved
           << "</span><span class=\"pill\">Epoch unavailable "
           << sensorPrincipal_.epochUnavailable
           << "</span><span class=\"pill\">Indeterminate " << sensorPrincipal_.indeterminate
           << "</span><span class=\"pill\">Direct handles "
           << sensorPrincipal_.directHandlesObserved
           << "</span><span class=\"pill\">Transitions " << sensorPrincipalTransitions_
           << "</span></p>"
           << "<p class=\"note\">Graph reason: " << htmlEscape(sensorPrincipal_.graphReason)
           << ". Direct ALSA capture (<code>/dev/snd/pcmC*D*c</code>) and V4L2 (<code>/dev/video*</code>) open handles are enumerated separately as possible bypass context. An open device handle is not streaming/content proof. PipeWire graph incompleteness, direct-handle coverage gaps, PID/start races, missing stable serials, or missing provenance epoch make absence-based interpretation unavailable. <code>authorization_state=not_implemented</code>; <code>intent_attribution=not_claimed</code>; <code>sensor_absence_claimed=false</code>; no audio/video content is captured.</p>"
           << "<table><thead><tr><th>Sensor relation</th><th>Exact principal</th><th>Epoch</th>"
           << "<th>PipeWire objects</th><th>Source context</th><th>State / reason</th></tr></thead><tbody>";
    std::size_t sensorRows = 0U;
    constexpr std::size_t kMaximumSensorRows = 250U;
    for (const auto& [key, relation] : sensorPrincipal_.relations) {
        (void)key;
        if (sensorRows >= kMaximumSensorRows) break;
        output << "<tr><td>" << htmlEscape(sensorClassName(relation.sensorClass))
               << "<br><span class=\"note\">" << htmlEscape(relation.applicationName)
               << (relation.applicationId.empty() ? "" : " / " + htmlEscape(relation.applicationId))
               << "</span></td><td>";
        if (relation.pid > 0 && relation.startTimeTicks != 0U) {
            output << "PID " << relation.pid << "<br>start_ticks=" << relation.startTimeTicks
                   << "<br><code>" << htmlEscape(relation.executable) << "</code>";
        } else {
            output << "unresolved";
        }
        output << "</td><td>";
        if (relation.provenanceEpochId != 0U) {
            output << "id=" << relation.provenanceEpochId
                   << "<br>revision=" << relation.provenanceEpochRevision;
        } else {
            output << "unavailable";
        }
        output << "</td><td>stream=" << relation.streamSerial
               << " (" << htmlEscape(mediaGraphObjectStateName(relation.streamState)) << ")"
               << "<br>source=" << relation.sourceSerial
               << " (" << htmlEscape(mediaGraphObjectStateName(relation.sourceState)) << ")"
               << "<br>link=" << relation.linkSerial
               << " (" << htmlEscape(mediaGraphLinkStateName(relation.linkState)) << ")</td><td>"
               << htmlEscape(relation.sourceMediaClass)
               << "<br>api=" << htmlEscape(relation.sourceDeviceApi)
               << "; form-factor=" << htmlEscape(relation.sourceDeviceFormFactor)
               << "<br>" << htmlEscape(relation.sourceDeviceDescription)
               << "<br><code>" << htmlEscape(relation.sourceDevicePath) << "</code></td><td>"
               << htmlEscape(sensorPrincipalStateName(relation.state))
               << "<br>" << htmlEscape(relation.reason) << "</td></tr>";
        ++sensorRows;
    }
    if (sensorRows == 0U) {
        output << "<tr><td colspan=\"6\" class=\"note\">No active PipeWire capture relation is retained in the current bounded snapshot. This is not a claim that the host had no sensor activity: consult media-graph and direct-device coverage.</td></tr>";
    }
    if (sensorPrincipal_.relationsEvaluated > sensorRows) {
        output << "<tr><td colspan=\"6\" class=\"note\">Table truncated after "
               << sensorRows << " of " << sensorPrincipal_.relationsEvaluated
               << " retained relations.</td></tr>";
    }
    output << "</tbody></table>"
           << "<h3>Direct device-handle context</h3>"
           << "<table><thead><tr><th>Sensor class</th><th>Process context</th><th>Device</th><th>Interpretation</th></tr></thead><tbody>";
    std::size_t directRows = 0U;
    constexpr std::size_t kMaximumDirectRows = 100U;
    for (const auto& handle : sensorPrincipal_.directHandles) {
        if (directRows >= kMaximumDirectRows) break;
        output << "<tr><td>" << htmlEscape(sensorClassName(handle.sensorClass))
               << "</td><td>PID " << handle.pid << " / start=" << handle.startTimeTicks
               << " / inventory_start=" << handle.inventoryStartTimeTicks
               << "</td><td><code>" << htmlEscape(handle.devicePath)
               << "</code></td><td>open_handle_not_streaming_or_content_proof; "
               << (handle.identityValidated ? "pid_generation_validated" : "exact_identity_unresolved")
               << "; " << htmlEscape(handle.identityReason) << "</td></tr>";
        ++directRows;
    }
    if (directRows == 0U) {
        output << "<tr><td colspan=\"4\" class=\"note\">No direct ALSA/V4L2 capture-device handle is retained in the current snapshot. Direct-device coverage complete="
               << (sensorPrincipal_.directHandleCoverageComplete ? "true" : "false")
               << "; absence is not claimed.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Transition observations are emitted for entered, principal/epoch-changed, indeterminate/re-established, and ended active graph relations. New observer blind intervals are evidence about sensor coverage, not evidence of entity guilt. Coverage Ledger records <code>sensor-media-graph</code> and <code>sensor-direct-device</code> separately.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Stable Socket Object Continuity v1</h2>"
           << "<p class=\"note\">Bounded observer model <code>"
           << htmlEscape(kStableSocketObjectContinuityModel) << "</code>, invariant <code>"
           << htmlEscape(kStableSocketObjectInvariant)
           << "</code>. Linux <code>NETLINK_SOCK_DIAG</code> supplies the kernel socket cookie used as an independent object witness. RESCUE joins that witness to the contemporaneous proc socket record by protocol + inode + local/remote endpoints. A bound cookie identifies the observed kernel socket object for its observed lifetime in the current network namespace; it does not prove network causality, authorization, benignity, or packet origin. Endpoint-tuple continuity by itself is explicitly not socket-object continuity.</p>"
           << "<p><span class=\"pill\">Relations " << stableSocketObjects_.relationsEvaluated
           << "</span><span class=\"pill\">Bound " << stableSocketObjects_.bound
           << "</span><span class=\"pill\">Unavailable " << stableSocketObjects_.unavailable
           << "</span><span class=\"pill\">Indeterminate " << stableSocketObjects_.indeterminate
           << "</span><span class=\"pill\">Cookie collisions " << stableSocketObjects_.cookieCollisions
           << "</span><span class=\"pill\">Tuple rebindings " << stableSocketTupleRebindings_
           << "</span><span class=\"pill\">Object tuple changes " << stableSocketObjectTupleChanges_
           << "</span></p>"
           << "<p class=\"note\">Backend available=" << (stableSocketObjects_.backendAvailable ? "true" : "false")
           << "; coverage complete=" << (stableSocketObjects_.coverageComplete ? "true" : "false")
           << "; sock_diag queries=" << stableSocketObjects_.diagQueriesSucceeded << "/"
           << stableSocketObjects_.diagQueriesAttempted
           << "; diag records=" << stableSocketObjects_.diagRecordsObserved
           << "; bounded omissions=" << stableSocketObjects_.boundedOmitted
           << "; diag bounded omissions=" << stableSocketObjects_.diagBoundedOmitted
           << ". Interpretation: <code>same_tuple_not_same_socket_object</code>; <code>network_activity_causal_attribution=not_claimed</code>.</p>"
           << "<table><thead><tr><th>Socket</th><th>Kernel object cookie</th><th>Object state</th><th>Reason</th></tr></thead><tbody>";
    std::size_t socketObjectRows = 0U;
    constexpr std::size_t kMaximumSocketObjectRows = 250U;
    for (const auto& [key, relation] : stableSocketObjects_.relations) {
        (void)key;
        if (socketObjectRows >= kMaximumSocketObjectRows) break;
        output << "<tr><td><code>" << htmlEscape(relation.protocol + " " + relation.localEndpoint +
                    (relation.remoteEndpoint.empty() ? "" : " -> " + relation.remoteEndpoint))
               << "</code><br><span class=\"note\">inode=" << relation.inode
               << "; state=" << htmlEscape(relation.stateLabel) << "</span></td><td><code>"
               << (relation.socketCookie == 0U ? "unavailable" : htmlEscape(socketCookieHex(relation.socketCookie)))
               << "</code></td><td>" << htmlEscape(socketObjectIdentityStateName(relation.state))
               << "</td><td>" << htmlEscape(relation.reason) << "</td></tr>";
        ++socketObjectRows;
    }
    if (socketObjectRows == 0U) {
        output << "<tr><td colspan=\"4\" class=\"note\">No active TCP/UDP socket relation was retained in the current bounded snapshot.</td></tr>";
    }
    if (stableSocketObjects_.relationsEvaluated > socketObjectRows) {
        output << "<tr><td colspan=\"4\" class=\"note\">Table truncated after "
               << socketObjectRows << " of " << stableSocketObjects_.relationsEvaluated
               << " relations.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Transition records are quiet on first observation. A <code>tuple-rebound</code> means the same endpoint tuple persisted while its complete observed cookie set became disjoint; an <code>object-tuple-changed</code> means the same kernel cookie was observed at a different endpoint tuple. Both are continuity facts, not suspicion or causality verdicts.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Process / Socket Ownership Continuity v1</h2>"
           << "<p class=\"note\">Bounded model <code>"
           << htmlEscape(kProcessSocketOwnershipContinuityModel) << "</code>, invariant <code>"
           << htmlEscape(kExactSocketOwnerInvariant)
           << "</code>. A socket ownership edge is retained only when the collector observes the socket inode in <code>/proc/net</code>, a <code>/proc/&lt;pid&gt;/fd</code> symlink naming that inode, and the same nonzero process start-time ticks before and after the bounded FD enumeration. This establishes an exact process identity for the observed socket ownership relation and rejects PID-reuse races. Shared ownership is representable and is not suspicious by itself. Unattributed sockets are explicit coverage limits, not malware findings. Conntrack remains an independent kernel flow witness, but its flow-to-socket join is endpoint correlation rather than kernel socket identity; RESCUE therefore does not claim that an exact socket owner caused a conntrack flow.</p>"
           << "<p><span class=\"pill\">Relations " << socketOwnership_.relationsEvaluated
           << "</span><span class=\"pill\">Coherent " << socketOwnership_.coherent
           << "</span><span class=\"pill\">Unattributed " << socketOwnership_.unattributed
           << "</span><span class=\"pill\">Identity conflict " << socketOwnership_.identityConflict
           << "</span><span class=\"pill\">Indeterminate " << socketOwnership_.indeterminate
           << "</span><span class=\"pill\">Shared ownership " << socketOwnership_.sharedOwnership
           << "</span><span class=\"pill\">Owner identities " << socketOwnership_.ownerIdentities
           << "</span><span class=\"pill\">Nodes " << socketOwnership_.nodeCount
           << "</span><span class=\"pill\">Edges " << socketOwnership_.edgeCount
           << "</span><span class=\"pill\">Transitions " << socketOwnershipTransitions_
           << "</span></p>"
           << "<p class=\"note\">Topology bound omissions=" << socketOwnership_.boundedOmitted
           << "; positive identity-conflict transition records="
           << socketOwnershipPositiveTransitions_
           << ". Interpretation: <code>ownership_evidence_not_network_causality</code>. "
           << "Network-event schema v4 transports exact owner start-time ticks. Collector protocol v"
           << kCollectorProtocolVersion << " prevents mixed binaries from silently disagreeing about that wire contract.</p>"
           << "<table><thead><tr><th>Socket</th><th>State</th><th>Exact owner identity</th>"
           << "<th>Ownership state</th><th>Reason</th></tr></thead><tbody>";
    std::size_t ownershipRows = 0U;
    constexpr std::size_t kMaximumOwnershipRows = 250U;
    for (const auto& [key, relation] : socketOwnership_.relations) {
        (void)key;
        if (relation.state == SocketOwnershipState::Coherent) continue;
        if (ownershipRows >= kMaximumOwnershipRows) break;
        std::string owners;
        for (const auto& owner : relation.owners) {
            if (!owners.empty()) owners += ", ";
            owners += "PID " + std::to_string(owner.pid) + "/start=" +
                      std::to_string(owner.startTimeTicks);
        }
        if (owners.empty()) owners = "unavailable";
        output << "<tr><td><code>" << htmlEscape(relation.protocol + " " +
                    relation.localEndpoint + (relation.remoteEndpoint.empty() ? "" : " -> " + relation.remoteEndpoint))
               << "</code><br><span class=\"note\">inode=" << relation.inode
               << "; uid=" << relation.socketUid << "</span></td><td>"
               << htmlEscape(relation.stateLabel) << "</td><td><code>" << htmlEscape(owners)
               << "</code></td><td>" << htmlEscape(socketOwnershipStateName(relation.state))
               << "</td><td>" << htmlEscape(relation.reason) << "</td></tr>";
        ++ownershipRows;
    }
    if (ownershipRows == 0U) {
        output << "<tr><td colspan=\"5\" class=\"note\">No unattributed, identity-conflict, or indeterminate socket ownership relations retained in the current bounded snapshot.</td></tr>";
    }
    const std::size_t nonCoherentOwnership = socketOwnership_.unattributed +
        socketOwnership_.identityConflict + socketOwnership_.indeterminate;
    if (nonCoherentOwnership > ownershipRows) {
        output << "<tr><td colspan=\"5\" class=\"note\">Table truncated after "
               << ownershipRows << " of " << nonCoherentOwnership
               << " non-coherent ownership relations.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Transition evidence is emitted only when an existing observed socket changes exact owners, loses attribution/exact identity, enters/changes/resolves an identity conflict, or a positive conflict relation ends without an observed resolution. New ordinary sockets do not flood the archive. Every operator report emits one bounded ownership checkpoint before report/evidence sealing.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Persistence Transition Coherence v1</h2>"
           << "<p class=\"note\">Bounded current-state/temporal model <code>"
           << htmlEscape(kPersistenceTransitionCoherenceModel) << "</code>. The first invariant <code>"
           << htmlEscape(kSystemdServiceExecCoherenceInvariant)
           << "</code> conservatively parses only simple absolute systemd service <code>ExecStart</code> declarations with no unresolved symlink alias, drop-in override, line continuation, root-image/root-directory, multiple command, quoting, environment, or specifier ambiguity. It relates configuration state to runtime service-cgroup membership and exact executable-object continuity. Cgroup membership is runtime context, not proof that systemd launched or wrote anything; writer identity is explicitly untrusted. A persistence seam is coherence evidence, not a malware verdict or causal attribution.</p>"
           << "<p><span class=\"pill\">Declarations " << persistenceCoherence_.declarationsConsidered
           << "</span><span class=\"pill\">Supported " << persistenceCoherence_.declarationsSupported
           << "</span><span class=\"pill\">Runtime matched " << persistenceCoherence_.runtimeMatched
           << "</span><span class=\"pill\">Nodes " << persistenceCoherence_.nodeCount
           << "</span><span class=\"pill\">Edges " << persistenceCoherence_.edgeCount
           << "</span><span class=\"pill\">Coherent " << persistenceCoherence_.coherent
           << "</span><span class=\"pill\">Positive seams " << persistenceCoherence_.positiveSeams
           << "</span><span class=\"pill\">No running target " << persistenceCoherence_.noRunningTarget
           << "</span><span class=\"pill\">Unsupported " << persistenceCoherence_.unsupportedDeclaration
           << "</span><span class=\"pill\">Indeterminate " << persistenceCoherence_.indeterminate
           << "</span><span class=\"pill\">Transitions " << persistenceCoherenceTransitions_
           << "</span></p>"
           << "<p class=\"note\">Seam breakdown: target-object-divergence="
           << persistenceCoherence_.targetObjectDivergence
           << "; target-missing=" << persistenceCoherence_.targetMissing
           << "; mapping-conflict=" << persistenceCoherence_.mappingConflict
           << "; relation/topology-bounded-omitted=" << persistenceCoherence_.boundedOmitted
           << "; executable-identity-dependency-omitted="
           << persistenceCoherence_.executableIdentityOmitted
           << "; unit-precedence-visibility="
           << (persistenceCoherence_.precedenceVisibilityComplete ? "complete" : "incomplete")
           << ". A no-running-target state is neutral: RESCUE does not query systemd active-state and does not infer that the service should be running.</p>"
           << "<table><thead><tr><th>Unit</th><th>Declaration</th><th>Runtime identity</th>"
           << "<th>State</th><th>Declared target object</th><th>Mapped object(s)</th>"
           << "<th>Reason</th></tr></thead><tbody>";
    std::size_t persistenceCoherenceRows = 0U;
    constexpr std::size_t kMaximumPersistenceCoherenceRows = 250U;
    for (const auto& entry : persistenceCoherence_.relations) {
        const PersistenceCoherenceRelation& relation = entry.second;
        if (relation.state == PersistenceCoherenceState::Coherent ||
            relation.state == PersistenceCoherenceState::NoRunningTarget) {
            continue;
        }
        if (persistenceCoherenceRows >= kMaximumPersistenceCoherenceRows) break;
        std::string mapped;
        for (const auto& object : relation.mappedObjects) {
            if (!mapped.empty()) mapped += ", ";
            mapped += fileObjectIdentityLabel(object);
        }
        if (mapped.empty()) mapped = "unavailable";
        const std::string targetObject = relation.targetObjectObserved
            ? fileObjectIdentityLabel(relation.targetObject)
            : (relation.targetMissing ? "missing" : "unavailable");
        output << "<tr><td><code>" << htmlEscape(relation.unitName)
               << "</code><br><span class=\"note\">" << htmlEscape(relation.unitPath)
               << "</span></td><td><code>" << htmlEscape(relation.declaredExecutable)
               << "</code></td><td>"
               << (relation.pid > 0
                       ? "PID " + std::to_string(relation.pid) + "<br>start_ticks=" +
                             std::to_string(relation.startTimeTicks)
                       : "not bound")
               << "</td><td>" << htmlEscape(persistenceCoherenceStateName(relation.state))
               << "</td><td><code>" << htmlEscape(targetObject)
               << "</code></td><td><code>" << htmlEscape(mapped)
               << "</code></td><td>" << htmlEscape(relation.reason) << "</td></tr>";
        ++persistenceCoherenceRows;
    }
    if (persistenceCoherenceRows == 0U) {
        output << "<tr><td colspan=\"7\" class=\"note\">No positive, unsupported, or indeterminate persistence-coherence relations retained in the current bounded snapshot.</td></tr>";
    }
    const std::size_t persistenceCoherenceNonRoutine =
        persistenceCoherence_.positiveSeams + persistenceCoherence_.unsupportedDeclaration +
        persistenceCoherence_.indeterminate;
    if (persistenceCoherenceNonRoutine > persistenceCoherenceRows) {
        output << "<tr><td colspan=\"7\" class=\"note\">Table truncated after "
               << persistenceCoherenceRows << " of " << persistenceCoherenceNonRoutine
               << " positive/unsupported/indeterminate relations.</td></tr>";
    }
    output << "</tbody></table>"
           << "<p class=\"note\">Transition evidence is archived only for positive seam entry/change/resolution/indeterminacy or when a positive relation ends without an observed coherent resolution. Report generation emits one bounded checkpoint. <code>writer_identity_trusted=false</code> and <code>causal_attribution=not_claimed</code> are invariant semantics, not temporary implementation caveats.</p>"
           << "</div>";

    output << "<div class=\"section\"><h2>Executable memory mappings</h2>"
           << "<p class=\"note\">Read-only bounded inventory from <code>/proc/&lt;pid&gt;/maps</code>. "
           << "Anonymous and memfd executable mappings are context, not proof of malicious behavior. "
           << "Firefox <code>[anon:js-executable-memory]</code> and explicit V8-runtime "
           << "<code>[anon:v8]</code> mappings are informational only when the process executable "
           << "matches the bounded runtime policy; the label alone is not trusted. Other W+X or "
           << "deleted executable mappings remain deterministic findings. Beta3 may annotate a small "
           << "anonymous private W+X mapping when the same exact process identity also maps libffi plus "
           << "GLib-family/Python runtime code; that is context only, never an allowlist or proof of "
           << "allocation origin, and it never suppresses stronger correlation. Rescue does not read raw "
           << "process memory.</p>"
           << "<p><span class=\"pill\">Expected JIT W+X retained: "
           << memoryPolicyCounts.expectedJitWritableExecutable
           << "</span><span class=\"pill\">Non-JIT W+X findings retained: "
           << memoryPolicyCounts.unexplainedWritableExecutable << "</span></p>"
           << "<table><thead><tr><th>PID / process</th><th>Identity</th><th>Address range</th>"
           << "<th>Permissions</th><th>Kind</th><th>Assessment</th><th>Backing</th>"
           << "<th>Device / inode</th></tr>"
           << "</thead><tbody>";
    std::size_t memoryRows = 0U;
    std::size_t reportableMemoryMappings = 0U;
    for (const auto& mapping : memoryMaps_.records) {
        if (reportableExecutableMapping(mapping)) ++reportableMemoryMappings;
    }
    for (const auto& mapping : memoryMaps_.records) {
        if (!reportableExecutableMapping(mapping)) continue;
        if (memoryRows >= options_.reportMemoryMapRows) break;
        const auto process = processes_.find(mapping.pid);
        const std::string processName = process == processes_.end() || process->second.name.empty()
            ? "?" : process->second.name;
        output << "<tr><td>PID " << mapping.pid << "<br>" << htmlEscape(processName);
        if (process != processes_.end() && process->second.uid >= 0) {
            output << "<br><span class=\"note\">UID " << process->second.uid
                   << (process->second.uid == 0 ? " (root)" : "") << "</span>";
        }
        output << "</td><td>start_ticks=" << mapping.processStartTimeTicks
               << "</td><td><code>" << htmlEscape(hexadecimalAddress(mapping.startAddress))
               << "-" << htmlEscape(hexadecimalAddress(mapping.endAddress))
               << "</code><br><span class=\"note\">offset="
               << htmlEscape(hexadecimalAddress(mapping.fileOffset)) << "</span></td><td><code>"
               << htmlEscape(mappingPermissions(mapping)) << "</code></td><td>"
               << htmlEscape(executableMappingKindName(mapping.kind)) << "</td><td>"
               << htmlEscape(executableMappingAssessment(
                      mapping, process == processes_.end() ? nullptr : &process->second,
                      memoryMaps_))
               << "</td><td><code>" << htmlEscape(mappingLocation(mapping))
               << "</code></td><td><code>"
               << htmlEscape(mapping.device) << " / " << mapping.inode
               << "</code></td></tr>";
        ++memoryRows;
    }
    if (memoryRows == 0U) {
        output << "<tr><td colspan=\"8\" class=\"note\">No anonymous, memfd, deleted, or writable+executable mappings were retained.</td></tr>";
    }
    output << "</tbody></table>";
    if (reportableMemoryMappings > memoryRows) {
        output << "<p class=\"note\">Table truncated after " << memoryRows
               << " of " << reportableMemoryMappings << " reportable mappings.</p>";
    }
    if (memoryMaps_.truncated) {
        output << "<p class=\"medium\">Collection reached a configured bound: "
               << memoryMaps_.recordsTruncated << " records omitted, "
               << memoryMaps_.processesTruncated << " process map sets truncated, and "
               << memoryMaps_.skippedProcesses << " processes skipped.</p>";
    }
    output << "</div>";

    output << "<div class=\"section\"><h2>Attributed network sockets</h2>"
           << "<p class=\"note\">Socket ownership is derived by joining /proc/net inode records with /proc/&lt;pid&gt;/fd links. "
           << "Entries without an owner may represent races, permissions, kernel-owned sockets, or sockets that closed during collection.</p>"
           << "<table><thead><tr><th>Protocol</th><th>Local</th><th>Remote</th><th>State</th><th>Inode</th>"
           << "<th>PID / UID</th><th>Process</th><th>Executable</th><th>Parent</th><th>Network namespace</th><th>Cgroup</th></tr></thead><tbody>";
    std::size_t networkRows = 0;
    constexpr std::size_t kMaximumNetworkRows = 1000U;
    for (const auto& socket : sockets_.records) {
        if (!socket.listening && !socket.connected) continue;
        if (networkRows >= kMaximumNetworkRows) break;
        if (socket.owners.empty()) {
            output << "<tr><td>" << htmlEscape(socket.protocol) << "</td><td><code>"
                   << htmlEscape(socket.localEndpoint) << "</code></td><td><code>"
                   << htmlEscape(socket.remoteEndpoint) << "</code></td><td>"
                   << htmlEscape(socket.state) << "</td><td>" << socket.inode
                   << "</td><td>unavailable</td><td colspan=\"5\" class=\"note\">No process owner resolved</td></tr>";
            ++networkRows;
            continue;
        }
        for (const auto& owner : socket.owners) {
            if (networkRows >= kMaximumNetworkRows) break;
            output << "<tr><td>" << htmlEscape(socket.protocol) << "</td><td><code>"
                   << htmlEscape(socket.localEndpoint) << "</code></td><td><code>"
                   << htmlEscape(socket.remoteEndpoint) << "</code></td><td>"
                   << htmlEscape(socket.state) << "</td><td>" << socket.inode << "</td><td>PID "
                   << owner.pid << " / UID " << owner.uid << "</td><td>"
                   << htmlEscape(owner.processName) << "</td><td><code>"
                   << htmlEscape(owner.executable) << "</code></td><td>PID "
                   << owner.parentPid << " " << htmlEscape(owner.parentName) << "<br><code>"
                   << htmlEscape(owner.parentExecutable) << "</code></td><td><code>"
                   << htmlEscape(owner.netNamespace) << "</code></td><td><code>"
                   << htmlEscape(owner.cgroup) << "</code></td></tr>";
            ++networkRows;
        }
    }
    if (networkRows == 0U) {
        output << "<tr><td colspan=\"11\" class=\"note\">No listening or established sockets were captured.</td></tr>";
    }
    output << "</tbody></table>";
    if (networkRows >= kMaximumNetworkRows) {
        output << "<p class=\"note\">Network table truncated at " << kMaximumNetworkRows << " rows.</p>";
    }
    output << "</div>";

    output << "<div class=\"section\"><h2>Security-related sysctls</h2><table><thead><tr><th>Name</th><th>Baseline</th><th>Current</th></tr></thead><tbody>";
    for (const auto& [name, baselineValue] : baseline_.sysctls) {
        const auto current = sysctls_.find(name);
        output << "<tr><td><code>" << htmlEscape(name) << "</code></td><td>"
               << htmlEscape(baselineValue) << "</td><td>"
               << htmlEscape(current == sysctls_.end() ? "unavailable" : current->second)
               << "</td></tr>";
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Critical file fingerprints</h2><table><thead><tr><th>Path</th><th>Baseline</th><th>Current</th></tr></thead><tbody>";
    for (const auto& [pathName, baselineValue] : baseline_.criticalHashes) {
        const auto current = criticalHashes_.find(pathName);
        output << "<tr><td><code>" << htmlEscape(pathName) << "</code></td><td><code>"
               << htmlEscape(baselineValue) << "</code></td><td><code>"
               << htmlEscape(current == criticalHashes_.end() ? "unavailable" : current->second)
               << "</code></td></tr>";
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section\"><h2>Persistence and package integrity</h2>"
           << "<p class=\"note\">Bounded inventory of systemd, cron, SSH, startup, loader, PAM/NSS, setuid/setgid and file-capability surfaces. A complete comparison with identical content, type, owner, group, mode, size, setuid/setgid state, capability and category is classified as an informational content-equivalent rewrite when only mtime differs. Writer identity is context only, never an allowlist. Incomplete comparisons and security-relevant metadata changes are not downgraded. Package verification uses Debian dpkg metadata directly. <strong>owned-unverified</strong> means dpkg ownership was found but no checksum was available; <strong>unowned</strong> means no dpkg owner was found. Neither state is a checksum failure by itself.</p>"
           << "<table><thead><tr><th>State</th><th>Count</th><th>Interpretation</th></tr></thead><tbody>"
           << "<tr><td class=\"ok\">verified</td><td>" << packageCounts.verified
           << "</td><td>Recorded package checksum matched.</td></tr>"
           << "<tr><td class=\"high\">mismatch</td><td>" << packageCounts.mismatches
           << "</td><td>Recorded package checksum did not match; active HIGH finding.</td></tr>"
           << "<tr><td class=\"high\">missing/unreadable</td><td>" << packageCounts.missing
           << "</td><td>A checksum-tracked file could not be read; active HIGH finding.</td></tr>"
           << "<tr><td class=\"note\">owned-unverified</td><td>" << packageCounts.ownedUnverified
           << "</td><td>Package-owned, but dpkg supplied no usable checksum; coverage information only.</td></tr>"
           << "<tr><td class=\"note\">unowned</td><td>" << packageCounts.unowned
           << "</td><td>Not owned by a dpkg package; inventory or signed-policy input, not a verification failure.</td></tr>"
           << "<tr><td class=\"note\">unknown</td><td>" << packageCounts.unknown
           << "</td><td>Unrecognized package-state encoding; coverage warning only.</td></tr>"
           << "</tbody></table>"
           << "<h3>Current content-equivalent rewrites</h3>"
           << "<table><thead><tr><th>Surface/path</th><th>Classification</th><th>Changed fields</th><th>Scoring</th></tr></thead><tbody>";
    std::size_t equivalentRows = 0U;
    if (contentEquivalentPersistence_.empty()) {
        output << "<tr><td colspan=\"4\" class=\"note\">No content-equivalent persistence rewrite is active at report time.</td></tr>";
    } else {
        for (const auto& [entry, assessment] : contentEquivalentPersistence_) {
            if (equivalentRows >= options_.reportPersistenceRows) break;
            output << "<tr><td><code>" << htmlEscape(entry) << "</code></td><td class=\"ok\">"
                   << htmlEscape(persistenceChangeClassName(assessment.classification))
                   << "</td><td><code>"
                   << htmlEscape(persistenceChangedFieldsText(assessment))
                   << "</code></td><td>INFO; no integrity-score penalty</td></tr>";
            ++equivalentRows;
        }
    }
    output << "</tbody></table>";
    if (contentEquivalentPersistence_.size() > equivalentRows) {
        output << "<p class=\"note\">Content-equivalent rewrite table truncated after "
               << equivalentRows << " of " << contentEquivalentPersistence_.size()
               << " rows.</p>";
    }
    output
           << "<h3>Detailed persistence inventory</h3>"
           << "<table><thead><tr><th>Surface/path</th><th>Fingerprint</th><th>Package state</th></tr></thead><tbody>";
    std::size_t persistenceRows = 0U;
    const std::size_t maximumPersistenceRows = options_.reportPersistenceRows;
    for (const auto& [entry, fingerprint] : persistence_.entries) {
        if (persistenceRows >= maximumPersistenceRows) break;
        const auto package = persistence_.packageIntegrity.find(entry);
        output << "<tr><td><code>" << htmlEscape(entry) << "</code></td><td><code>"
               << htmlEscape(fingerprint) << "</code></td><td><code>"
               << htmlEscape(package == persistence_.packageIntegrity.end() ? "not-covered" : package->second)
               << "</code></td></tr>";
        ++persistenceRows;
    }
    if (persistenceRows == 0U) {
        output << "<tr><td colspan=\"3\" class=\"note\">No persistence inventory was available.</td></tr>";
    }
    output << "</tbody></table>";
    if (persistence_.entries.size() > persistenceRows) {
        output << "<p class=\"note\">Table truncated after " << persistenceRows << " rows.</p>";
    }
    output << "</div>";

    output << "<div class=\"section\"><h2>Selected observation timeline ("
           << reportObservations.size() << ")</h2>"
           << "<p class=\"note\">This compact report includes the bounded priority history and a recent live window. "
           << "The complete session stream is stored in rotated gzip segments under <code>"
           << htmlEscape(observationArchive_.health().sessionDirectory)
           << "</code>.</p><table><thead><tr><th>#</th><th>Time</th><th>Severity</th><th>Type</th><th>Source</th><th>Observation</th>";
    if (options_.includeStructuredMetadata) output << "<th>Structured metadata</th>";
    output << "</tr></thead><tbody>";
    for (const auto& [sequence, observation] : reportObservations) {
        (void)sequence;
        output << "<tr><td>" << observation.sequence << "</td><td>"
               << htmlEscape(timeString(observationWallTime(observation), "%Y-%m-%d %H:%M:%S"))
               << "</td><td class=\"" << severityCss(observation.severity) << "\">"
               << severityName(observation.severity) << "</td><td>"
               << htmlEscape(observationTypeName(observation.type)) << "</td><td>"
               << htmlEscape(observation.source) << "</td><td>"
               << htmlEscape(observation.message) << "</td>";
        if (options_.includeStructuredMetadata) {
            output << "<td><div>" << observationContextHtml(observation) << "</div><div>"
                   << attributesHtml(observation) << "</div><details><summary>JSON</summary><code>"
                   << htmlEscape(observationToJson(observation))
                   << "</code></details></td>";
        }
        output << "</tr>";
    }
    output << "</tbody></table></div>";

    output << "<div class=\"section note\"><p>Recommended follow-up for high-severity findings: preserve evidence, avoid rebooting unless containment requires it, disconnect unneeded networks, and validate from trusted offline media or a known-good host.</p></div>"
           << "</div></body></html>";
    std::string reportWriteError;
    if (!atomicWriteFile(path, output.str(), 0600U, false, reportWriteError)) {
        addObservation(Severity::High, "report",
                       "Could not atomically write HTML report: " + path + " (" +
                           reportWriteError + ")",
                       {{}, {}, {}, {{"path", path}, {"error", reportWriteError}}});
        return "";
    }

    EvidenceBundleMetadata metadata;
    metadata.host = hostname_;
    metadata.rescueVersion = kVersion;
    metadata.baselineUuid = baselineStatus_.metadata ? baselineStatus_.metadata->uuid : "ephemeral";
    metadata.reportPath = path;
    metadata.reportSha256 = sha256File(path);
    metadata.collectorSessionId = collectorSessionId_.empty() ? "direct" : collectorSessionId_;
    metadata.collectorStartedUnixMs = collectorStartedUnixMs_;
    metadata.collectorRestartCount = collectorRestartCount_;
    metadata.createdUnixMs = unixTimeMilliseconds();
    std::string evidencePath;
    bool evidenceOk = false;
    if (archiveCheckpointReady) {
        std::vector<std::string> archiveSegments;
        archiveSegments.reserve(observationArchive_.segments().size());
        for (const auto& segment : observationArchive_.segments()) {
            archiveSegments.push_back(segment.fileName);
        }
        evidencePath = path + ".evidence.index.json";
        const EvidenceIndexWriteResult evidence = writeEvidenceIndexFromArchive(
            observationArchive_.health().sessionDirectory, archiveSegments, evidencePath,
            metadata, options_.evidencePrivateKeyPath);
        evidenceOk = evidence.ok;
        if (!evidence.ok) {
            addObservation(Severity::High, "evidence",
                           "Could not write segmented report evidence: " + evidence.error,
                           {{}, {}, {}, {{"path", evidencePath}, {"mode", "segmented-index"}}});
        } else {
            addObservation(evidence.signedIndex ? Severity::Info : Severity::Low, "evidence",
                           std::string(evidence.signedIndex ? "Signed" : "Unsigned") +
                               " segmented report evidence saved: " + evidencePath,
                           {{}, {}, {}, {{"path", evidencePath},
                                          {"segments", std::to_string(evidence.segmentCount)},
                                          {"records", std::to_string(evidence.recordCount)},
                                          {"omitted_records", std::to_string(evidence.omittedRecords)},
                                          {"first_sequence", std::to_string(evidence.firstSequence)},
                                          {"last_sequence", std::to_string(evidence.lastSequence)},
                                          {"final_checkpoint_hash", evidence.finalCheckpointHash},
                                          {"index_payload_sha256", evidence.indexPayloadHash},
                                          {"key_id", evidence.keyId},
                                          {"signed", evidence.signedIndex ? "true" : "false"}}});
        }
    } else {
        evidencePath = path + ".evidence.jsonl";
        const EvidenceWriteResult evidence = evidenceChain_.writeBundle(
            evidencePath, metadata, options_.evidencePrivateKeyPath);
        evidenceOk = evidence.ok;
        if (!evidence.ok) {
            addObservation(Severity::High, "evidence",
                           "Could not write fallback evidence sidecar: " + evidence.error,
                           {{}, {}, {}, {{"path", evidencePath}, {"mode", "bounded-fallback"}}});
        } else {
            addObservation(evidence.signedCheckpoint ? Severity::Info : Severity::Low, "evidence",
                           std::string(evidence.signedCheckpoint ? "Signed" : "Unsigned") +
                               " bounded fallback evidence sidecar saved: " + evidencePath,
                           {{}, {}, {}, {{"path", evidencePath}, {"final_hash", evidence.finalHash},
                                          {"key_id", evidence.keyId},
                                          {"checkpoint_hash", evidence.checkpointHash},
                                          {"segment_index", std::to_string(evidence.segmentIndex)},
                                          {"dropped_records", std::to_string(evidenceChain_.droppedRecords())},
                                          {"signed", evidence.signedCheckpoint ? "true" : "false"}}});
        }
    }

    lastReportPath_ = path;
    addObservation(Severity::Info, "report", "HTML report saved successfully: " + path,
                   {{}, {}, {}, {{"path", path}, {"format", "html"},
                                  {"evidence_path", evidenceOk ? evidencePath : "unavailable"}}});
    return path;
}

std::string RescueApp::severityCss(Severity severity) {
    switch (severity) {
        case Severity::High: return "high";
        case Severity::Medium: return "medium";
        case Severity::Low: return "low";
        case Severity::Info: return "ok";
    }
    return "";
}

std::string RescueApp::row(const std::string& key, const std::string& value) {
    return "<tr><th>" + htmlEscape(key) + "</th><td>" + htmlEscape(value) + "</td></tr>";
}

std::string RescueApp::percent(double value) {
    std::ostringstream output;
    output << std::fixed << std::setprecision(1) << value << '%';
    return output.str();
}

std::string RescueApp::loads() const {
    std::ostringstream output;
    output << std::fixed << std::setprecision(2) << metrics_.load1 << " / "
           << metrics_.load5 << " / " << metrics_.load15;
    return output.str();
}

std::string RescueApp::inventoryCard(const std::string& name, std::size_t baseline,
                                     std::size_t current) {
    std::ostringstream output;
    output << "<div class=\"card\"><strong>" << htmlEscape(name)
           << "</strong><p>Baseline: " << baseline << "<br>Current: " << current
           << "</p></div>";
    return output.str();
}

std::size_t RescueApp::processExecutableCount() const {
    std::set<std::string> paths;
    for (const auto& [pid, process] : processes_) {
        (void)pid;
        if (!process.exe.empty()) paths.insert(process.exe);
    }
    return paths.size();
}

} // namespace rescue
