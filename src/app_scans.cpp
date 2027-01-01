#include "rescue/app.hpp"

#include "rescue/persistence_semantics.hpp"

#include "rescue/collectors.hpp"
#include "rescue/correlation.hpp"
#include "rescue/executable_identity.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"

#include <algorithm>
#include <charconv>
#include <iomanip>
#include <iterator>
#include <sstream>
#include <sys/inotify.h>
#include <sys/stat.h>

namespace rescue {
namespace {

std::string processPathFindingKey(const ProcessInfo& process) {
    return "proc-path:" + std::to_string(process.pid) + ":" +
           (process.startTimeTicks > 0U ? std::to_string(process.startTimeTicks) : "unknown");
}

ObservationContext processContext(const ProcessInfo& process) {
    ObservationContext context;
    context.pid = process.pid;
    if (process.parentPid >= 0) context.parentPid = process.parentPid;
    if (process.uid >= 0) context.uid = process.uid;
    if (!process.name.empty()) context.attributes.emplace("process_name", process.name);
    if (!process.exe.empty()) context.attributes.emplace("executable", process.exe);
    if (!process.commandLine.empty()) context.attributes.emplace("command_line", process.commandLine);
    if (process.startTimeTicks > 0U) {
        context.attributes.emplace("start_time_ticks", std::to_string(process.startTimeTicks));
    }
    if (!process.netNamespace.empty()) {
        context.attributes.emplace("network_namespace", process.netNamespace);
    }
    if (!process.cgroup.empty()) context.attributes.emplace("cgroup", process.cgroup);
    if (process.tracerPid > 0) {
        context.attributes.emplace("tracer_pid", std::to_string(process.tracerPid));
    }
    return context;
}


std::string hexadecimal(std::uint64_t value) {
    std::ostringstream output;
    output << std::hex << value;
    return output.str();
}

std::string mappingPermissions(const ExecutableMapping& mapping) {
    std::string permissions;
    permissions.push_back(mapping.readable ? 'r' : '-');
    permissions.push_back(mapping.writable ? 'w' : '-');
    permissions.push_back(mapping.executable ? 'x' : '-');
    permissions.push_back(mapping.privateMapping ? 'p' : 's');
    return permissions;
}

std::string mappingLocation(const ExecutableMapping& mapping) {
    if (!mapping.path.empty()) return mapping.path;
    return "[anonymous]";
}

ObservationContext memoryMapContext(const ExecutableMapping& mapping,
                                    const ProcessInfo* process) {
    ObservationContext context;
    context.pid = mapping.pid;
    if (process) {
        if (process->parentPid >= 0) context.parentPid = process->parentPid;
        if (process->uid >= 0) context.uid = process->uid;
        if (!process->name.empty()) context.attributes.emplace("process_name", process->name);
        if (!process->exe.empty()) context.attributes.emplace("executable", process->exe);
        if (!process->commandLine.empty()) {
            context.attributes.emplace("command_line", process->commandLine);
        }
        if (!process->netNamespace.empty()) {
            context.attributes.emplace("network_namespace", process->netNamespace);
        }
        if (!process->cgroup.empty()) context.attributes.emplace("cgroup", process->cgroup);
    }
    context.attributes.emplace("start_time_ticks",
                               std::to_string(mapping.processStartTimeTicks));
    context.attributes.emplace("mapping_start", "0x" + hexadecimal(mapping.startAddress));
    context.attributes.emplace("mapping_end", "0x" + hexadecimal(mapping.endAddress));
    context.attributes.emplace("mapping_size",
                               std::to_string(mapping.endAddress - mapping.startAddress));
    context.attributes.emplace("mapping_permissions", mappingPermissions(mapping));
    context.attributes.emplace("mapping_kind", executableMappingKindName(mapping.kind));
    context.attributes.emplace("mapping_path", mappingLocation(mapping));
    context.attributes.emplace("mapping_device", mapping.device);
    context.attributes.emplace("mapping_inode", std::to_string(mapping.inode));
    context.attributes.emplace("mapping_deleted", mapping.deleted ? "true" : "false");
    context.attributes.emplace("memory_backend", "proc-maps");
    return context;
}

std::string memoryProcessKey(const std::string& prefix,
                             const ExecutableMapping& mapping) {
    return prefix + ':' + std::to_string(mapping.pid) + ':' +
           std::to_string(mapping.processStartTimeTicks);
}

bool memoryFindingProcessIdentity(const std::string& key, int& pid,
                                  std::uint64_t& startTicks) {
    const auto firstSeparator = key.find(':');
    const auto secondSeparator = firstSeparator == std::string::npos
        ? std::string::npos : key.find(':', firstSeparator + 1U);
    if (firstSeparator == std::string::npos || secondSeparator == std::string::npos ||
        key.find(':', secondSeparator + 1U) != std::string::npos) return false;
    const auto pidBegin = key.data() + firstSeparator + 1U;
    const auto pidEnd = key.data() + secondSeparator;
    const auto ticksBegin = pidEnd + 1;
    const auto ticksEnd = key.data() + key.size();
    int parsedPid = -1;
    std::uint64_t parsedTicks = 0U;
    const auto pidResult = std::from_chars(pidBegin, pidEnd, parsedPid);
    const auto ticksResult = std::from_chars(ticksBegin, ticksEnd, parsedTicks);
    if (pidResult.ec != std::errc{} || pidResult.ptr != pidEnd || parsedPid <= 0 ||
        ticksResult.ec != std::errc{} || ticksResult.ptr != ticksEnd ||
        parsedTicks == 0U) return false;
    pid = parsedPid;
    startTicks = parsedTicks;
    return true;
}

std::string networkRecordKey(const NetworkSocket& record) {
    if (record.listening) return record.protocol + " " + record.localEndpoint;
    if (record.connected) {
        return record.protocol + " " + record.localEndpoint + " -> " + record.remoteEndpoint;
    }
    return {};
}

const NetworkSocket* findNetworkRecord(const SocketSnapshot& snapshot,
                                       const std::string& key) {
    for (const auto& record : snapshot.records) {
        if (networkRecordKey(record) == key) return &record;
    }
    return nullptr;
}

ObservationContext networkContext(const NetworkSocket* record,
                                  const std::map<int, ProcessInfo>& processes) {
    ObservationContext context;
    if (!record) return context;
    context.attributes.emplace("protocol", record->protocol);
    context.attributes.emplace("local_endpoint", record->localEndpoint);
    context.attributes.emplace("remote_endpoint", record->remoteEndpoint);
    context.attributes.emplace("socket_state", record->state);
    context.attributes.emplace("socket_inode", std::to_string(record->inode));
    context.attributes.emplace("socket_uid", std::to_string(record->socketUid));
    context.attributes.emplace("owner_count", std::to_string(record->owners.size()));
    if (!record->owners.empty()) {
        const auto& owner = record->owners.front();
        context.pid = owner.pid;
        if (owner.parentPid >= 0) context.parentPid = owner.parentPid;
        if (owner.uid >= 0) context.uid = owner.uid;
        if (!owner.processName.empty()) context.attributes.emplace("process_name", owner.processName);
        if (!owner.executable.empty()) context.attributes.emplace("executable", owner.executable);
        if (!owner.parentName.empty()) context.attributes.emplace("parent_process_name", owner.parentName);
        if (!owner.parentExecutable.empty()) context.attributes.emplace("parent_executable", owner.parentExecutable);
        if (!owner.netNamespace.empty()) context.attributes.emplace("network_namespace", owner.netNamespace);
        if (!owner.cgroup.empty()) context.attributes.emplace("cgroup", owner.cgroup);
        if (owner.startTimeTicks > 0U) {
            context.attributes.emplace("start_time_ticks",
                                       std::to_string(owner.startTimeTicks));
            context.attributes.emplace("owner_identity_witness",
                                       "collector-stable-/proc/<pid>/fd+stat");
            const auto process = processes.find(owner.pid);
            const bool reconciled = process != processes.end() &&
                process->second.startTimeTicks == owner.startTimeTicks;
            context.attributes.emplace("owner_identity_reconciled",
                                       reconciled ? "true" : "false");
        } else {
            context.attributes.emplace("owner_identity_witness", "unavailable");
        }
    } else {
        context.attributes.emplace("attribution", "unavailable");
    }
    return context;
}

std::string ownerSuffix(const NetworkSocket* record) {
    if (!record || record->owners.empty()) return " [owner unavailable]";
    const auto& owner = record->owners.front();
    std::string result = " [PID " + std::to_string(owner.pid);
    if (!owner.processName.empty()) result += " " + owner.processName;
    if (record->owners.size() > 1U) {
        result += ", +" + std::to_string(record->owners.size() - 1U) + " owner(s)";
    }
    return result + "]";
}

std::string reconciliationProcessLabel(const ProcessInfo& process) {
    std::string label = "PID " + std::to_string(process.pid);
    if (!process.name.empty()) label += " " + process.name;
    if (!process.exe.empty()) label += " -> " + process.exe;
    if (process.startTimeTicks > 0U) {
        label += " [start=" + std::to_string(process.startTimeTicks) + "]";
    }
    return label;
}

std::string reconciliationSummary(const ProcessReconciliationResult& result) {
    std::string message = "Process event/snapshot reconciliation requires attention";
    std::size_t included = 0U;
    for (const auto& issue : result.issues) {
        if (!issue.active) continue;
        message += included == 0U ? ": " : "; ";
        message += reconciliationProcessLabel(issue.process) + " (" + issue.kind +
                   ", scans=" + std::to_string(issue.consecutiveScans) + ")";
        if (++included == 5U) break;
    }
    if (result.activeIssueCount > included) {
        message += "; +" + std::to_string(result.activeIssueCount - included) + " more";
    }
    return message;
}

} // namespace


void RescueApp::pollProcessEvents(Clock::time_point now) {
    if (now - lastProcessEventPoll_ <
        std::chrono::milliseconds(options_.processEventPollMs)) return;
    lastProcessEventPoll_ = now;

    if (!collectorClient_ || !collectorSocketActive_) {
        processEventHealth_ = {};
        processEventStatusMessage_ = "collector process events unavailable; snapshot polling active";
        return;
    }

    bool receivedAnyBatch = false;
    for (int iteration = 0; iteration < 4; ++iteration) {
        ProcessEventBatch batch;
        std::string error;
        if (!collectorClient_->requestProcessEvents(
                processEventCursor_, static_cast<std::uint32_t>(options_.processEventMaxBatch),
                batch, error)) {
            processEventStatusMessage_ = "process-event request failed; snapshot polling active: " + error;
            if (!processEventStateAnnounced_) {
                addObservation(Severity::Low, "collector",
                               "Event-driven process telemetry unavailable; periodic /proc reconciliation remains active",
                               {{}, {}, {}, {{"backend", "cn_proc"},
                                             {"fallback", "proc_snapshot"},
                                             {"error", error}}});
                processEventStateAnnounced_ = true;
            }
            return;
        }
        collectorHealth_ = collectorClient_->health();
        processEventHealth_ = batch;
        receivedAnyBatch = true;

        const std::uint64_t cursorLost =
            eventCursorLoss(processEventCursor_, batch.firstAvailableSequence);
        const bool cursorGap = cursorLost != 0U;
        const bool lossIncreased = batch.droppedEvents > lastProcessEventDropped_;
        if (cursorGap) processEventCursorLost_ += cursorLost;
        if (cursorGap || lossIncreased) {
            lastProcessEventLossIncrease_ = now;
            ObservationContext context;
            context.attributes = {
                {"backend", batch.backend},
                {"first_available_sequence", std::to_string(batch.firstAvailableSequence)},
                {"requested_after_sequence", std::to_string(processEventCursor_)},
                {"collector_loss_total", std::to_string(batch.droppedEvents)},
                {"client_cursor_lost_events", std::to_string(cursorLost)},
                {"client_cursor_lost_total", std::to_string(processEventCursorLost_)},
                {"kernel_sequence_gaps", std::to_string(batch.kernelSequenceGaps)},
                {"socket_drop_events", std::to_string(batch.socketDropEvents)},
                {"ring_evictions", std::to_string(batch.ringEvictions)},
                {"overrun_events", std::to_string(batch.overrunEvents)},
                {"receive_buffer_bytes", std::to_string(batch.receiveBufferBytes)}
            };
            setFinding("process-event-loss", Severity::Medium, "collector",
                       "Process-event telemetry reported loss; periodic /proc reconciliation is compensating",
                       true, std::move(context));
        }
        lastProcessEventDropped_ = std::max(lastProcessEventDropped_, batch.droppedEvents);

        if (batch.available && batch.subscribed) {
            processEventStatusMessage_ = "CN_PROC execution/exit telemetry active";
            if (!processEventStateAnnounced_) {
                addObservation(Severity::Info, "collector",
                               "Event-driven process execution and exit telemetry is active",
                               {{}, {}, {}, {{"backend", batch.backend},
                                             {"fallback", "proc_snapshot"},
                                             {"retained_first_sequence", std::to_string(batch.firstAvailableSequence)},
                                             {"retained_last_sequence", std::to_string(batch.lastSequence)}}});
                processEventStateAnnounced_ = true;
            }
        } else {
            processEventStatusMessage_ = "CN_PROC unavailable; snapshot polling active";
            if (!processEventStateAnnounced_) {
                addObservation(Severity::Low, "collector",
                               "Kernel process connector is unavailable; periodic /proc reconciliation remains active",
                               {{}, {}, {}, {{"backend", batch.backend},
                                             {"fallback", "proc_snapshot"},
                                             {"error", batch.lastError}}});
                processEventStateAnnounced_ = true;
            }
        }

        for (const auto& event : batch.events) {
            if (event.sequence <= processEventCursor_) continue;
            applyProcessEvent(event);
            processEventCursor_ = event.sequence;
            ++processEventsApplied_;
        }

        if (batch.events.size() < options_.processEventMaxBatch ||
            processEventCursor_ >= batch.lastSequence) break;
    }

    const bool lossStableLongEnough = receivedAnyBatch &&
        processEventHealth_.available && processEventHealth_.subscribed &&
        now - lastProcessEventLossIncrease_ >=
            std::chrono::seconds(options_.processEventLossResolveSeconds);
    if ((processEventHealth_.droppedEvents == 0U &&
         processEventCursorLost_ == 0U) || lossStableLongEnough) {
        setFinding("process-event-loss", Severity::Medium, "collector",
                   "Process-event telemetry reported loss", false,
                   {{}, {}, {}, {{"historical_collector_loss",
                                  std::to_string(processEventHealth_.droppedEvents)},
                                 {"historical_client_cursor_loss",
                                  std::to_string(processEventCursorLost_)},
                                 {"stable_seconds",
                                  std::to_string(options_.processEventLossResolveSeconds)}}});
    }
}

void RescueApp::applyProcessEvent(const ProcessEventRecord& event) {
    processReconciler_.applyEvent(event);
    const bool threadLifecycle = event.taskPid > 0 && event.taskTgid > 0 &&
        event.taskPid != event.taskTgid &&
        (event.kind == ProcessEventKind::Fork || event.kind == ProcessEventKind::Exit);
    if (threadLifecycle) return;

    auto eventContext = [&](const ProcessInfo& process) {
        ObservationContext context = processContext(process);
        if (!context.pid && event.pid > 0) context.pid = event.pid;
        if (!context.parentPid && event.parentPid >= 0) context.parentPid = event.parentPid;
        if (!context.uid && event.uid >= 0) context.uid = event.uid;
        context.attributes.emplace("backend", "cn_proc");
        context.attributes.emplace("process_event", processEventKindName(event.kind));
        context.attributes.emplace("process_event_sequence", std::to_string(event.sequence));
        context.attributes.emplace("kernel_timestamp_ns",
                                   std::to_string(event.kernelTimestampNanoseconds));
        context.attributes.emplace("kernel_cpu", std::to_string(event.cpu));
        context.attributes.emplace("connector_sequence",
                                   std::to_string(event.connectorSequence));
        context.attributes.emplace("task_pid", std::to_string(event.taskPid));
        context.attributes.emplace("task_tgid", std::to_string(event.taskTgid));
        return context;
    };

    switch (event.kind) {
        case ProcessEventKind::Fork: {
            if (event.process.pid > 0 && event.process.pid == event.pid) {
                processes_[event.pid] = event.process;
            }
            break;
        }
        case ProcessEventKind::Exec: {
            ProcessInfo process = event.process;
            if (process.pid <= 0) process.pid = event.pid;
            if (process.parentPid < 0) process.parentPid = event.parentPid;
            if (process.uid < 0) process.uid = event.uid;
            processes_[process.pid] = process;
            if (calibrating_) {
                if (!process.exe.empty()) baseline_.processExecutables.insert(process.exe);
                break;
            }
            addObservation(Severity::Info, "process",
                           "Executed PID " + std::to_string(process.pid) + " " +
                               (process.name.empty() ? "?" : process.name) +
                               (process.exe.empty() ? "" : " -> " + process.exe),
                           eventContext(process));
            const std::string currentPathKey = processPathFindingKey(process);
            const std::string pidPathPrefix = "proc-path:" + std::to_string(process.pid);
            std::vector<std::string> stalePathKeys;
            for (const auto& [key, finding] : findings_) {
                if (!finding.active) continue;
                if (key == pidPathPrefix ||
                    (key.rfind(pidPathPrefix + ":", 0U) == 0U && key != currentPathKey)) {
                    stalePathKeys.push_back(key);
                }
            }
            for (const auto& key : stalePathKeys) {
                const auto found = findings_.find(key);
                if (found != findings_.end()) {
                    setFinding(key, found->second.severity, found->second.category,
                               found->second.message, false, eventContext(process));
                }
            }
            if (isSuspiciousExecutablePath(process.exe)) {
                const Severity severity = process.exe.find(" (deleted)") != std::string::npos
                    ? Severity::High : Severity::Medium;
                auto context = eventContext(process);
                context.attributes.emplace("reason",
                    process.exe.find(" (deleted)") != std::string::npos
                        ? "deleted_executable" : "writable_temporary_path");
                setFinding(currentPathKey, severity, "process",
                           "Suspicious executable path for PID " + std::to_string(process.pid) +
                               " (" + process.name + "): " + process.exe,
                           true, std::move(context));
            } else {
                setFinding(currentPathKey, Severity::Medium, "process",
                           "Suspicious executable path", false, eventContext(process));
            }
            break;
        }
        case ProcessEventKind::Exit: {
            ProcessInfo process;
            const auto existing = processes_.find(event.pid);
            if (existing != processes_.end()) process = existing->second;
            else {
                process.pid = event.pid;
                process.parentPid = event.parentPid;
                process.uid = event.uid;
            }
            if (!calibrating_) {
                auto context = eventContext(process);
                context.attributes.emplace("exit_code_raw", std::to_string(event.exitCode));
                context.attributes.emplace("exit_signal", std::to_string(event.exitSignal));
                addObservation(Severity::Info, "process",
                               "Exited PID " + std::to_string(event.pid) +
                                   (process.name.empty() ? "" : " " + process.name) +
                                   " (status=" + std::to_string(event.exitCode) +
                                   ", signal=" + std::to_string(event.exitSignal) + ")",
                               std::move(context));
            }
            processes_.erase(event.pid);
            const std::string pathPrefix = "proc-path:" + std::to_string(event.pid);
            std::vector<std::string> exitingPathKeys;
            for (const auto& [key, finding] : findings_) {
                if (finding.active &&
                    (key == pathPrefix || key.rfind(pathPrefix + ":", 0U) == 0U)) {
                    exitingPathKeys.push_back(key);
                }
            }
            for (const auto& key : exitingPathKeys) {
                const auto found = findings_.find(key);
                if (found != findings_.end()) {
                    setFinding(key, found->second.severity, found->second.category,
                               found->second.message, false, eventContext(process));
                }
            }
            setFinding("traced:" + std::to_string(event.pid), Severity::Medium,
                       "process", "Process was traced", false);
            break;
        }
        case ProcessEventKind::Uid: {
            ProcessInfo process = event.process;
            if (process.pid <= 0) process.pid = event.pid;
            const auto previous = processes_.find(event.pid);
            const int previousUid = previous == processes_.end() ? -1 : previous->second.uid;
            if (process.uid < 0) process.uid = event.uid;
            processes_[event.pid] = process;
            if (!calibrating_ && event.uid == 0 && previousUid > 0) {
                auto context = eventContext(process);
                context.attributes.emplace("previous_uid", std::to_string(previousUid));
                context.attributes.emplace("new_uid", "0");
                addObservation(Severity::Medium, "process",
                               "PID " + std::to_string(event.pid) +
                                   " changed effective UID to root",
                               std::move(context));
            }
            break;
        }
        case ProcessEventKind::Ptrace: {
            ProcessInfo process = event.process;
            if (process.pid <= 0) process.pid = event.pid;
            if (!calibrating_) {
                auto context = eventContext(process);
                context.attributes.emplace("tracer_tgid", std::to_string(event.parentTgid));
                addObservation(Severity::Low, "process",
                               "Ptrace relationship changed for PID " +
                                   std::to_string(event.pid) + "; tracer PID " +
                                   std::to_string(event.parentTgid),
                               std::move(context));
            }
            break;
        }
        case ProcessEventKind::Coredump: {
            if (!calibrating_) {
                ProcessInfo process;
                const auto existing = processes_.find(event.pid);
                if (existing != processes_.end()) process = existing->second;
                else process.pid = event.pid;
                addObservation(Severity::Low, "process",
                               "PID " + std::to_string(event.pid) + " produced a core dump",
                               eventContext(process));
            }
            break;
        }
        case ProcessEventKind::Comm: {
            auto existing = processes_.find(event.pid);
            if (existing != processes_.end() && !event.comm.empty()) existing->second.name = event.comm;
            break;
        }
        case ProcessEventKind::Gid:
            break;
    }
}

void RescueApp::pollNetworkEvents(Clock::time_point now) {
    bool lossObservedThisPoll = false;
    if (now - lastNetworkEventPoll_ <
        std::chrono::milliseconds(options_.networkEventPollMs)) return;
    lastNetworkEventPoll_ = now;

    if (!collectorClient_ || !collectorSocketActive_) {
        networkEventHealth_ = {};
        networkEventStatusMessage_ = "collector network events unavailable; socket snapshots active";
        return;
    }

    for (int iteration = 0; iteration < 4; ++iteration) {
        NetworkEventBatch batch;
        std::string error;
        if (!collectorClient_->requestNetworkEvents(
                networkEventCursor_, static_cast<std::uint32_t>(options_.networkEventMaxBatch),
                batch, error)) {
            networkEventStatusMessage_ =
                "network-event request failed; socket snapshots active: " + error;
            if (!networkEventStateAnnounced_) {
                addObservation(Severity::Low, "collector",
                               "Network event telemetry unavailable; periodic socket snapshots remain active",
                               {{}, {}, {}, {{"backend", "conntrack/proc-net-delta"},
                                             {"fallback", "socket_snapshot"},
                                             {"error", error}}});
                networkEventStateAnnounced_ = true;
            }
            return;
        }
        collectorHealth_ = collectorClient_->health();
        networkEventHealth_ = batch;
        const std::uint64_t cursorLost =
            eventCursorLoss(networkEventCursor_, batch.firstAvailableSequence);
        const bool cursorGap = cursorLost != 0U;
        const bool lossIncreased = batch.droppedEvents > lastNetworkEventDropped_;
        if (cursorGap) networkEventCursorLost_ += cursorLost;
        if (cursorGap || lossIncreased) {
            lossObservedThisPoll = true;
            setFinding("network-event-loss", Severity::Medium, "collector",
                       "Network-event telemetry reported loss; socket snapshots are reconciling state",
                       true,
                       {{}, {}, {}, {{"backend", batch.backend},
                                     {"first_available_sequence", std::to_string(batch.firstAvailableSequence)},
                                     {"requested_after_sequence", std::to_string(networkEventCursor_)},
                                     {"collector_loss_total", std::to_string(batch.droppedEvents)},
                                     {"client_cursor_lost_events", std::to_string(cursorLost)},
                                     {"client_cursor_lost_total", std::to_string(networkEventCursorLost_)},
                                     {"ring_evictions", std::to_string(batch.ringEvictions)}}});
        }
        lastNetworkEventDropped_ = std::max(lastNetworkEventDropped_, batch.droppedEvents);
        networkEventStatusMessage_ = batch.kernelSubscribed
            ? "kernel conntrack events active with proc-net listener reconciliation"
            : "proc-net delta telemetry active; kernel conntrack unavailable";
        if (!networkEventStateAnnounced_) {
            addObservation(batch.kernelSubscribed ? Severity::Info : Severity::Low, "collector",
                           batch.kernelSubscribed
                               ? "Kernel conntrack connection events are active; proc-net reconciles listeners and state"
                               : "Kernel network events are unavailable; bounded proc-net delta fallback is active",
                           {{}, {}, {}, {{"backend", batch.backend},
                                         {"kernel_subscribed", batch.kernelSubscribed ? "true" : "false"},
                                         {"kernel_events", std::to_string(batch.kernelEvents)},
                                         {"fallback_events", std::to_string(batch.fallbackEvents)},
                                         {"kernel_overruns", std::to_string(batch.kernelOverruns)},
                                         {"fallback", "socket_snapshot"}}});
            networkEventStateAnnounced_ = true;
        }
        for (const auto& event : batch.events) {
            if (event.sequence <= networkEventCursor_) continue;
            applyNetworkEvent(event);
            networkEventCursor_ = event.sequence;
            ++networkEventsApplied_;
        }
        if (batch.events.size() < options_.networkEventMaxBatch ||
            networkEventCursor_ >= batch.lastSequence) break;
    }
    if (!lossObservedThisPoll && networkEventHealth_.droppedEvents == 0U) {
        setFinding("network-event-loss", Severity::Medium, "collector",
                   "Network-event telemetry reported loss", false);
    }
}

void RescueApp::applyNetworkEvent(const NetworkEventRecord& event) {
    const NetworkSocket& socket = event.socket;
    ObservationContext context = networkContext(&socket, processes_);
    context.attributes.emplace("backend", event.origin);
    context.attributes.emplace("network_event", networkEventKindName(event.kind));
    context.attributes.emplace("network_event_sequence", std::to_string(event.sequence));
    context.attributes.emplace("received_unix_ms", std::to_string(event.receivedUnixMilliseconds));
    context.attributes.emplace("kernel_sequence", std::to_string(event.kernelSequence));
    context.attributes.emplace("network_event_schema", std::to_string(event.schemaVersion));
    context.attributes.emplace("socket_ownership_interpretation",
                               "ownership_evidence_not_network_causality");
    if (event.origin == "conntrack") {
        context.attributes.emplace("network_activity_witness", "kernel-conntrack");
        context.attributes.emplace("activity_socket_binding",
            socket.inode != 0U
                ? "endpoint-correlated-to-observed-proc-socket-not-kernel-socket-identity"
                : "unattributed-kernel-flow");
        context.attributes.emplace("network_activity_causal_attribution", "not_claimed");
    } else {
        context.attributes.emplace("network_activity_witness", "proc-net-delta");
        context.attributes.emplace("activity_socket_binding", "direct-observed-socket-state-delta");
        context.attributes.emplace("network_activity_causal_attribution", "not_claimed");
    }

    const bool tcpServiceListener = event.kind == NetworkEventKind::ListenerOpened &&
        socket.protocol.rfind("tcp", 0) == 0;
    Severity severity = tcpServiceListener ? Severity::Medium : Severity::Info;
    if (!socket.owners.empty() && isSuspiciousExecutablePath(socket.owners.front().executable)) {
        severity = Severity::High;
        context.attributes.emplace("suspicious_owner_path", "true");
    }

    const std::string endpoint = socket.listening
        ? socket.protocol + " " + socket.localEndpoint
        : socket.protocol + " " + socket.localEndpoint + " -> " + socket.remoteEndpoint;
    addObservation(severity, "network",
                   std::string(networkEventKindName(event.kind)) + ": " + endpoint +
                       ownerSuffix(&socket),
                   context);

    if (tcpServiceListener && !calibrating_ &&
        baseline_.listeners.find(socket.protocol + " " + socket.localEndpoint) ==
            baseline_.listeners.end()) {
        setFinding("listener:" + socket.protocol + " " + socket.localEndpoint,
                   severity, "network",
                   "New listening socket outside baseline: " + socket.protocol + " " +
                       socket.localEndpoint + ownerSuffix(&socket),
                   true, std::move(context));
    }
}

void RescueApp::performScans(Clock::time_point now) {
    const bool processDue = now - lastProcessScan_ >= std::chrono::milliseconds(options_.processScanMs);
    const bool socketDue = now - lastSocketScan_ >= std::chrono::milliseconds(options_.socketScanMs);
    const bool integrityDue = now - lastIntegrityScan_ >= std::chrono::milliseconds(options_.integrityScanMs);
    if ((processDue || socketDue || integrityDue) && collectorClient_) {
        (void)refreshCollectorSnapshot(true);
    } else if (!collectorClient_) {
        collectorSnapshot_.reset();
    }
    if (processDue) {
        scanProcessState();
        scanMemoryMapState();
        lastProcessScan_ = now;
    }
    if (socketDue) {
        scanSocketState();
        scanStableSocketObjectContinuityState();
        scanProcessSocketOwnershipState();
        lastSocketScan_ = now;
    }
    if (integrityDue) {
        scanResourceMeterInventoryState();
        scanIntegrityState();
        lastIntegrityScan_ = now;
    }
    if (!calibrating_ &&
        now - lastMismatchScan_ >= std::chrono::milliseconds(options_.mismatchScanMs)) {
        scanProcessViewMismatch();
        lastMismatchScan_ = now;
    }
    if (!calibrating_ &&
        now - lastExecutableIdentityScan_ >=
            std::chrono::milliseconds(options_.mismatchScanMs)) {
        scanExecutableIdentityState();
        scanTemporalConsistencyGraphState();
        scanExecutableMemoryProvenanceState();
        scanExecutionProvenanceEpochState();
        scanSensorPrincipalState();
        scanPersistenceTransitionCoherenceState();
        lastExecutableIdentityScan_ = now;
    }

    if (now - lastMetricsAt_ >= std::chrono::milliseconds(options_.metricsScanMs)) {
        const double elapsed = std::chrono::duration<double>(now - lastMetricsAt_).count();
        metrics_ = readMetrics(processes_, sockets_, static_cast<int>(modules_.size()),
                               static_cast<int>(mounts_.size()), elapsed,
                               prevCpuTotal_, prevCpuIdle_, prevRx_, prevTx_);
        lastMetricsAt_ = now;
    }

    const auto resolvedCases = refreshIncidentCases(
        incidents_, findings_, std::time(nullptr), options_.incidentResolveSeconds);
    for (const auto& id : resolvedCases) {
        const auto found = incidents_.find(id);
        addObservation(Severity::Info, "incident",
                       "Incident case resolved after its supporting signals became inactive: " + id,
                       {{}, {}, {}, {{"incident_id", id}, {"incident_state", "resolved"},
                                     {"resolution_reason", found != incidents_.end()
                                         ? found->second.resolutionReason : "expired"}}});
    }
}

void RescueApp::scanProcessState() {
    auto current = collectorSnapshot_ ? collectorSnapshot_->processes : scanProcesses();

    if (processEventHealth_.available && processEventHealth_.subscribed &&
        !processReconciler_.seeded()) {
        processReconciler_.seed(current, processEventHealth_.subscriptionBootTicks,
                                processEventCursor_);
        addObservation(Severity::Info, "collector",
                       "Initialized synchronized process reconciliation state",
                       {{}, {}, {}, {{"secondary_view", "cn_proc"},
                                     {"seed_count", std::to_string(current.size())},
                                     {"event_watermark", std::to_string(processEventCursor_)},
                                     {"subscription_boot_ticks",
                                      std::to_string(processEventHealth_.subscriptionBootTicks)}}});
    }

    if (calibrating_) {
        for (const auto& [pid, process] : current) {
            (void)pid;
            if (!process.exe.empty()) baseline_.processExecutables.insert(process.exe);
        }
    } else if (!processes_.empty()) {
        int startsLogged = 0;
        int exitsLogged = 0;
        for (const auto& [pid, process] : current) {
            if (processes_.find(pid) == processes_.end()) {
                if (startsLogged < 12) {
                    auto context = processContext(process);
                    context.attributes.emplace("backend", "proc_snapshot");
                    context.attributes.emplace("action", "start");
                    context.attributes.emplace("reconciliation",
                        processEventHealth_.available && processEventHealth_.subscribed ? "true" : "false");
                    addObservation(Severity::Info, "process",
                                   std::string(processEventHealth_.available && processEventHealth_.subscribed
                                                   ? "Reconciled start for PID " : "Started PID ") +
                                       std::to_string(pid) + " " +
                                       (process.name.empty() ? "?" : process.name) +
                                       (process.exe.empty() ? "" : " -> " + process.exe),
                                   std::move(context));
                }
                ++startsLogged;
            }
        }
        if (startsLogged > 12) {
            addObservation(Severity::Info, "process",
                           std::to_string(startsLogged - 12) +
                               " additional processes started",
                           {{}, {}, {}, {{"suppressed_count", std::to_string(startsLogged - 12)},
                                         {"action", "start"}}});
        }

        for (const auto& [pid, process] : processes_) {
            if (current.find(pid) == current.end()) {
                if (exitsLogged < 8) {
                    auto context = processContext(process);
                    context.attributes.emplace("backend", "proc_snapshot");
                    context.attributes.emplace("action", "exit");
                    context.attributes.emplace("reconciliation",
                        processEventHealth_.available && processEventHealth_.subscribed ? "true" : "false");
                    addObservation(Severity::Info, "process",
                                   std::string(processEventHealth_.available && processEventHealth_.subscribed
                                                   ? "Reconciled exit for PID " : "Exited PID ") +
                                       std::to_string(pid) + " " + process.name,
                                   std::move(context));
                }
                ++exitsLogged;
            }
        }
        if (exitsLogged > 8) {
            addObservation(Severity::Info, "process",
                           std::to_string(exitsLogged - 8) +
                               " additional processes exited",
                           {{}, {}, {}, {{"suppressed_count", std::to_string(exitsLogged - 8)},
                                         {"action", "exit"}}});
        }
    }

    std::set<std::string> activeProcessFindings;
    if (!calibrating_) {
        for (const auto& [pid, process] : current) {
            if (isSuspiciousExecutablePath(process.exe)) {
                const std::string key = processPathFindingKey(process);
                activeProcessFindings.insert(key);
                const Severity severity = process.exe.find(" (deleted)") != std::string::npos
                                              ? Severity::High
                                              : Severity::Medium;
                auto context = processContext(process);
                context.attributes.emplace("reason", process.exe.find(" (deleted)") != std::string::npos
                                                         ? "deleted_executable"
                                                         : "writable_temporary_path");
                setFinding(key, severity, "process",
                           "Suspicious executable path for PID " + std::to_string(pid) +
                               " (" + process.name + "): " + process.exe,
                           true, std::move(context));
            }
            if (process.tracerPid > 0 && (process.uid == 0 || pid == 1)) {
                const std::string key = "traced:" + std::to_string(pid);
                activeProcessFindings.insert(key);
                setFinding(key, Severity::Medium, "process",
                           "Privileged process PID " + std::to_string(pid) + " (" + process.name +
                               ") is being traced by PID " + std::to_string(process.tracerPid),
                           true, processContext(process));
            }
        }
        for (auto& [key, finding] : findings_) {
            if (finding.active &&
                (key.rfind("proc-path:", 0) == 0 || key.rfind("traced:", 0) == 0) &&
                activeProcessFindings.find(key) == activeProcessFindings.end()) {
                setFinding(key, finding.severity, finding.category, finding.message, false);
            }
        }
    }

    processes_ = std::move(current);
}

void RescueApp::scanMemoryMapState() {
    MemoryMapSnapshot current = collectorSnapshot_
                                    ? collectorSnapshot_->memoryMaps
                                    : scanExecutableMemoryMaps(processes_);
    const bool incompleteCoverage = current.truncated ||
        current.unreadableProcesses != 0U || current.malformedLines != 0U ||
        current.oversizedLines != 0U;

    if (!memoryMapStateAnnounced_) {
        addObservation(!current.available ? Severity::Medium :
                           (incompleteCoverage ? Severity::Low : Severity::Info),
                       "memory",
                       current.available
                           ? "Executable memory-map visibility active"
                           : "Executable memory-map visibility unavailable",
                       {{}, {}, {}, {{"backend", current.backend},
                                     {"processes_considered", std::to_string(current.processesConsidered)},
                                     {"processes_scanned", std::to_string(current.processesScanned)},
                                     {"unreadable_processes", std::to_string(current.unreadableProcesses)},
                                     {"retained_records", std::to_string(current.records.size())},
                                     {"truncated", current.truncated ? "true" : "false"}}});
        memoryMapStateAnnounced_ = true;
    }

    if (!current.available) {
        setFinding("memory-coverage", Severity::Medium, "visibility",
                   "Executable memory-map visibility is unavailable", true,
                   {{}, {}, {}, {{"backend", current.backend}, {"available", "false"}}});
        memoryMapPolicyCounts_ = countRetainedMemoryMapPolicy(current, processes_);
        memoryMaps_ = std::move(current);
        return;
    }
    if (incompleteCoverage) {
        setFinding("memory-coverage", Severity::Low, "visibility",
                   "Executable memory-map inventory has incomplete or bounded coverage", true,
                   {{}, {}, {}, {{"backend", current.backend},
                                  {"records_truncated", std::to_string(current.recordsTruncated)},
                                  {"processes_skipped", std::to_string(current.skippedProcesses)},
                                  {"processes_truncated", std::to_string(current.processesTruncated)},
                                  {"unreadable_processes", std::to_string(current.unreadableProcesses)},
                                  {"malformed_lines", std::to_string(current.malformedLines)},
                                  {"oversized_lines", std::to_string(current.oversizedLines)},
                                  {"lines_scanned", std::to_string(current.linesScanned)}}});
    } else {
        const auto existing = findings_.find("memory-coverage");
        if (existing != findings_.end() && existing->second.active) {
            setFinding("memory-coverage", existing->second.severity, existing->second.category,
                       existing->second.message, false);
        }
    }

    if (calibrating_) {
        memoryMapPolicyCounts_ = countRetainedMemoryMapPolicy(current, processes_);
        memoryMaps_ = std::move(current);
        return;
    }

    std::set<std::string> previousMappings;
    for (const auto& mapping : memoryMaps_.records) {
        previousMappings.insert(executableMappingIdentity(mapping));
    }

    struct MappingGroup {
        std::size_t count{0U};
        const ExecutableMapping* representative{nullptr};
    };
    std::map<std::string, MappingGroup> expectedJitWritableExecutable;
    std::map<std::string, MappingGroup> writableExecutable;
    std::map<std::string, MappingGroup> deletedExecutable;
    std::set<std::string> activeExpectedJitKeys;
    std::set<std::string> activeFindingKeys;
    std::size_t newInterestingMappings = 0U;
    std::size_t detailedMappings = 0U;
    const bool comparableMappingHistory = memoryMaps_.available &&
        !memoryMaps_.truncated && memoryMaps_.unreadableProcesses == 0U &&
        memoryMaps_.malformedLines == 0U && memoryMaps_.oversizedLines == 0U &&
        !incompleteCoverage;

    for (const auto& mapping : current.records) {
        const auto process = processes_.find(mapping.pid);
        const ProcessInfo* processInfo = process == processes_.end() ? nullptr : &process->second;
        if (mapping.writable) {
            if (expectedJitWritableExecutableMapping(mapping, processInfo)) {
                const std::string key = memoryProcessKey("memory-jit", mapping);
                auto& group = expectedJitWritableExecutable[key];
                ++group.count;
                if (!group.representative) group.representative = &mapping;
            } else {
                const std::string key = memoryProcessKey("memory-wx", mapping);
                auto& group = writableExecutable[key];
                ++group.count;
                if (!group.representative) group.representative = &mapping;
            }
        }
        if (mapping.kind == ExecutableMappingKind::Deleted) {
            const std::string key = memoryProcessKey("memory-deleted", mapping);
            auto& group = deletedExecutable[key];
            ++group.count;
            if (!group.representative) group.representative = &mapping;
        }

        const bool anonymousLike = mapping.kind == ExecutableMappingKind::Anonymous ||
                                   mapping.kind == ExecutableMappingKind::Memfd;
        if (!comparableMappingHistory || !anonymousLike || mapping.writable ||
            mapping.kind == ExecutableMappingKind::Deleted ||
            previousMappings.find(executableMappingIdentity(mapping)) != previousMappings.end()) {
            continue;
        }
        ++newInterestingMappings;
        if (detailedMappings >= 12U) continue;
        auto context = memoryMapContext(mapping, processInfo);
        context.attributes.emplace("memory_signal",
            mapping.kind == ExecutableMappingKind::Memfd ? "memfd_executable" :
                                                           "anonymous_executable");
        addObservation(Severity::Low, "memory",
                       "New " + std::string(executableMappingKindName(mapping.kind)) +
                           " executable mapping for PID " + std::to_string(mapping.pid) +
                           " at 0x" + hexadecimal(mapping.startAddress) + "-0x" +
                           hexadecimal(mapping.endAddress) + " " + mappingLocation(mapping),
                       std::move(context));
        ++detailedMappings;
    }
    if (newInterestingMappings > detailedMappings) {
        addObservation(Severity::Low, "memory",
                       std::to_string(newInterestingMappings - detailedMappings) +
                           " additional new anonymous or memfd executable mappings",
                       {{}, {}, {}, {{"suppressed_count",
                                     std::to_string(newInterestingMappings - detailedMappings)},
                                    {"memory_signal", "anonymous_or_memfd_executable"}}});
    }

    for (const auto& [key, group] : expectedJitWritableExecutable) {
        if (!group.representative) continue;
        activeExpectedJitKeys.insert(key);
        if (expectedJitMemoryProcesses_.find(key) != expectedJitMemoryProcesses_.end()) {
            continue;
        }
        const auto process = processes_.find(group.representative->pid);
        const ProcessInfo* processInfo = process == processes_.end() ? nullptr : &process->second;
        auto context = memoryMapContext(*group.representative, processInfo);
        context.attributes.emplace("memory_signal", "expected_jit_writable_executable");
        context.attributes.emplace("memory_classification", "expected_jit");
        context.attributes.emplace("mapping_count", std::to_string(group.count));
        addObservation(Severity::Info, "memory",
                       "Expected JIT writable+executable memory in PID " +
                           std::to_string(group.representative->pid) +
                           (processInfo && !processInfo->name.empty()
                                ? " (" + processInfo->name + ")" : "") +
                           ": " + std::to_string(group.count) + " mapping(s) " +
                           mappingLocation(*group.representative),
                       std::move(context));
    }
    if (incompleteCoverage) {
        expectedJitMemoryProcesses_.insert(activeExpectedJitKeys.begin(),
                                           activeExpectedJitKeys.end());
    } else {
        expectedJitMemoryProcesses_ = std::move(activeExpectedJitKeys);
    }

    for (const auto& [key, group] : writableExecutable) {
        if (!group.representative) continue;
        activeFindingKeys.insert(key);
        const auto process = processes_.find(group.representative->pid);
        const ProcessInfo* processInfo = process == processes_.end() ? nullptr : &process->second;
        auto context = memoryMapContext(*group.representative, processInfo);
        context.attributes.emplace("memory_signal", "writable_executable");
        context.attributes.emplace("memory_observation", "confirmed");
        context.attributes.emplace("hardening_effect", "w_x_weakened");
        context.attributes.emplace("mapping_count", std::to_string(group.count));
        context.attributes.emplace("process_privilege",
                                   processInfo && processInfo->uid == 0 ? "root" :
                                   (processInfo && processInfo->uid > 0 ? "user" : "unknown"));
        const auto runtimeContext = executableMemoryRuntimeContext(
            *group.representative, processInfo, current);
        context.attributes.emplace("libffi_loaded", runtimeContext.libffiLoaded ? "true" : "false");
        context.attributes.emplace("glib_family_loaded",
                                   runtimeContext.glibFamilyLoaded ? "true" : "false");
        context.attributes.emplace("python_runtime",
                                   runtimeContext.pythonRuntime ? "true" : "false");
        context.attributes.emplace("runtime_attribution",
            runtimeContext.plausibleFfiTrampoline ? "plausible_not_proven" : "not_attributed");
        if (runtimeContext.plausibleFfiTrampoline) {
            context.attributes.emplace("runtime_context", "libffi_ffi_trampoline_candidate");
        }
        if (comparableMappingHistory) {
            context.attributes.emplace("mapping_history",
                previousMappings.find(executableMappingIdentity(*group.representative)) !=
                        previousMappings.end()
                    ? "present_in_previous_complete_scan" : "newly_observed");
        } else {
            context.attributes.emplace("mapping_history", "coverage_not_comparable");
        }
        std::string message =
            "Confirmed writable+executable memory in PID " +
            std::to_string(group.representative->pid) +
            (processInfo && !processInfo->name.empty() ? " (" + processInfo->name + ")" : "") +
            ": " + std::to_string(group.count) + " mapping(s)";
        if (runtimeContext.plausibleFfiTrampoline) {
            message += "; plausible libffi runtime trampoline context (origin unproven)";
        }
        setFinding(key, Severity::Medium, "memory", message, true, std::move(context));
    }
    for (const auto& [key, group] : deletedExecutable) {
        if (!group.representative) continue;
        activeFindingKeys.insert(key);
        const auto process = processes_.find(group.representative->pid);
        const ProcessInfo* processInfo = process == processes_.end() ? nullptr : &process->second;
        auto context = memoryMapContext(*group.representative, processInfo);
        context.attributes.emplace("memory_signal", "deleted_executable_mapping");
        context.attributes.emplace("mapping_count", std::to_string(group.count));
        setFinding(key, Severity::Medium, "memory",
                   "Deleted file remains executable-mapped in PID " +
                       std::to_string(group.representative->pid) +
                       (processInfo && !processInfo->name.empty() ? " (" + processInfo->name + ")" : "") +
                       ": " + mappingLocation(*group.representative),
                   true, std::move(context));
    }

    const bool completeCurrentCoverage = !incompleteCoverage;
    for (auto& [key, finding] : findings_) {
        if (!finding.active ||
            (key.rfind("memory-wx:", 0U) != 0U &&
             key.rfind("memory-deleted:", 0U) != 0U)) continue;
        if (activeFindingKeys.find(key) == activeFindingKeys.end()) {
            int pid = -1;
            std::uint64_t startTicks = 0U;
            const bool parsedIdentity = memoryFindingProcessIdentity(key, pid, startTicks);
            const auto process = parsedIdentity ? processes_.find(pid) : processes_.end();
            const bool processIdentityStillExists = process != processes_.end() &&
                process->second.startTimeTicks == startTicks;
            if (!completeCurrentCoverage && processIdentityStillExists) continue;
            setFinding(key, finding.severity, finding.category, finding.message, false);
        }
    }

    memoryMapPolicyCounts_ = countRetainedMemoryMapPolicy(current, processes_);
    memoryMaps_ = std::move(current);
}


void RescueApp::scanExecutableIdentityState() {
    const ExecutableIdentitySnapshot current =
        scanExecutableIdentityContinuity(processes_, memoryMaps_);
    std::map<std::string, std::string> currentSignatures;

    for (const auto& entry : current.witnesses) {
        const std::string& key = entry.first;
        const ExecutableIdentityWitness& witness = entry.second;
        const std::string signature = executableIdentitySignature(witness);
        currentSignatures.emplace(key, signature);
        const auto previous = executableIdentitySignatures_.find(key);
        const bool changed = previous == executableIdentitySignatures_.end() ||
            previous->second != signature;
        if (!changed) continue;

        const auto addIdentityAttributes = [&](ObservationContext& context) {
            context.pid = witness.pid;
            context.attributes.emplace("start_time_ticks",
                                       std::to_string(witness.startTimeTicks));
            if (!witness.processName.empty()) {
                context.attributes.emplace("process_name", witness.processName);
            }
            if (!witness.executablePath.empty()) {
                context.attributes.emplace("executable", witness.executablePath);
            }
            context.attributes.emplace("continuity_state",
                                       executableIdentityStateName(witness.state));
            context.attributes.emplace("witness_model",
                "proc-exe-path+proc-maps-object+filesystem-stat");
            context.attributes.emplace("procfs_independence",
                "corroborating_not_independent");
            context.attributes.emplace("continuity_interpretation",
                "evidence_not_verdict");
            if (!witness.mappingPath.empty()) {
                context.attributes.emplace("mapping_path", witness.mappingPath);
            }
            if (witness.mappingObjectObserved) {
                context.attributes.emplace("mapping_object",
                    fileObjectIdentityLabel(witness.mappingObject));
            }
            if (witness.currentPathObserved) {
                context.attributes.emplace("current_path_object",
                    fileObjectIdentityLabel(witness.currentPathObject));
            } else if (witness.currentPathMissing) {
                context.attributes.emplace("current_path_object", "missing");
            } else {
                context.attributes.emplace("current_path_object", "unavailable");
            }
            context.attributes.emplace("continuity_reason", witness.reason);
        };

        const bool interesting = witness.state == ExecutableIdentityState::PathReplaced ||
            witness.state == ExecutableIdentityState::PathMissing ||
            witness.state == ExecutableIdentityState::MappingConflict;
        if (interesting) {
            ObservationContext context;
            addIdentityAttributes(context);
            addObservation(Severity::Medium, "executable-identity",
                "Executable identity continuity changed for PID " +
                    std::to_string(witness.pid) + " [start=" +
                    std::to_string(witness.startTimeTicks) + "]: " + witness.reason,
                std::move(context));
            continue;
        }

        if (previous != executableIdentitySignatures_.end()) {
            const bool previouslyInteresting =
                previous->second.rfind("path-replaced|", 0U) == 0U ||
                previous->second.rfind("path-missing|", 0U) == 0U ||
                previous->second.rfind("mapping-conflict|", 0U) == 0U;
            if (witness.state == ExecutableIdentityState::Coherent && previouslyInteresting) {
                ObservationContext context;
                addIdentityAttributes(context);
                addObservation(Severity::Info, "executable-identity",
                    "Executable identity continuity is coherent again for PID " +
                        std::to_string(witness.pid) + " [start=" +
                        std::to_string(witness.startTimeTicks) + "]",
                    std::move(context));
            } else if (witness.state == ExecutableIdentityState::Indeterminate &&
                       previouslyInteresting) {
                ObservationContext context;
                addIdentityAttributes(context);
                addObservation(Severity::Info, "executable-identity",
                    "Executable identity continuity became indeterminate after a prior drift/conflict for PID " +
                        std::to_string(witness.pid) + " [start=" +
                        std::to_string(witness.startTimeTicks) + "]: " + witness.reason,
                    std::move(context));
            }
        }
    }

    executableIdentity_ = current;
    executableIdentitySignatures_ = std::move(currentSignatures);
}


void RescueApp::scanTemporalConsistencyGraphState() {
    const TemporalConsistencyGraphSnapshot current =
        buildTemporalConsistencyGraph(executableIdentity_);
    std::map<std::string, std::string> currentSignatures;
    std::map<std::string, ExecutableObjectSeamState> currentStates;

    const auto mappedObjectsLabel = [](const ExecutableObjectSeam& seam) {
        std::string value;
        for (const auto& object : seam.mappedObjects) {
            if (!value.empty()) value += ',';
            value += object;
        }
        return value.empty() ? std::string("unavailable") : value;
    };

    for (const auto& entry : current.seams) {
        const std::string& key = entry.first;
        const ExecutableObjectSeam& seam = entry.second;
        const std::string signature = executableObjectSeamSignature(seam);
        currentSignatures.emplace(key, signature);
        currentStates.emplace(key, seam.state);

        const auto previousSignature = temporalGraphSignatures_.find(key);
        const auto previousState = temporalGraphStates_.find(key);
        const bool firstSeen = previousSignature == temporalGraphSignatures_.end();
        const bool changed = firstSeen || previousSignature->second != signature;
        if (!changed) continue;

        TemporalSeamTransition transition = TemporalSeamTransition::None;
        if (firstSeen) {
            if (executableObjectSeamIsPositive(seam.state)) {
                transition = TemporalSeamTransition::EnteredSeam;
            }
        } else if (previousState != temporalGraphStates_.end()) {
            transition = classifyTemporalSeamTransition(
                previousState->second, seam.state, previousSignature->second != signature);
        }
        if (transition == TemporalSeamTransition::None) continue;

        ObservationContext context;
        context.pid = seam.pid;
        context.attributes.emplace("start_time_ticks", std::to_string(seam.startTimeTicks));
        if (!seam.processName.empty()) {
            context.attributes.emplace("process_name", seam.processName);
        }
        if (!seam.executablePath.empty()) {
            context.attributes.emplace("executable", seam.executablePath);
        }
        context.attributes.emplace("graph_schema",
                                   std::to_string(kTemporalConsistencyGraphSchemaVersion));
        context.attributes.emplace("graph_model", kTemporalConsistencyGraphModel);
        context.attributes.emplace("invariant", kExecutableObjectSeamInvariant);
        context.attributes.emplace("invariant_version",
                                   std::to_string(kExecutableObjectSeamInvariantVersion));
        context.attributes.emplace("graph_transition", temporalSeamTransitionName(transition));
        context.attributes.emplace("seam_state", executableObjectSeamStateName(seam.state));
        if (previousState != temporalGraphStates_.end()) {
            context.attributes.emplace("previous_seam_state",
                executableObjectSeamStateName(previousState->second));
        }
        context.attributes.emplace("mapped_objects", mappedObjectsLabel(seam));
        context.attributes.emplace("current_path_object", seam.currentPathObject);
        context.attributes.emplace("procfs_witness_relationship",
                                   seam.procfsWitnessRelationship);
        context.attributes.emplace("filesystem_witness_relationship",
                                   "separate_filesystem_state_view");
        context.attributes.emplace("graph_interpretation", seam.interpretation);
        context.attributes.emplace("seam_reason", seam.reason);
        context.attributes.emplace("continuity_source", "executable-identity-v1");

        const bool positiveTransition = transition == TemporalSeamTransition::EnteredSeam ||
            transition == TemporalSeamTransition::ChangedSeam;
        addObservation(positiveTransition ? Severity::Medium : Severity::Info,
                       "temporal-graph",
                       "Temporal Consistency Graph " + std::string(temporalSeamTransitionName(transition)) +
                           " for PID " + std::to_string(seam.pid) + " [start=" +
                           std::to_string(seam.startTimeTicks) + "]: " + seam.reason,
                       std::move(context));
        ++temporalGraphTransitions_;
        if (positiveTransition) ++temporalGraphPositiveTransitions_;
    }

    temporalGraph_ = current;
    temporalGraphSignatures_ = std::move(currentSignatures);
    temporalGraphStates_ = std::move(currentStates);
}

void RescueApp::emitTemporalGraphCheckpoint() {
    ObservationContext context;
    context.attributes.emplace("graph_schema",
                               std::to_string(kTemporalConsistencyGraphSchemaVersion));
    context.attributes.emplace("graph_model", kTemporalConsistencyGraphModel);
    context.attributes.emplace("invariant", kExecutableObjectSeamInvariant);
    context.attributes.emplace("invariant_version",
                               std::to_string(kExecutableObjectSeamInvariantVersion));
    context.attributes.emplace("graph_checkpoint", "true");
    context.attributes.emplace("identities_evaluated",
                               std::to_string(temporalGraph_.identitiesEvaluated));
    context.attributes.emplace("nodes", std::to_string(temporalGraph_.nodes.size()));
    context.attributes.emplace("edges", std::to_string(temporalGraph_.edges.size()));
    context.attributes.emplace("coherent", std::to_string(temporalGraph_.coherent));
    context.attributes.emplace("positive_seams", std::to_string(temporalGraph_.positiveSeams));
    context.attributes.emplace("object_divergence",
                               std::to_string(temporalGraph_.objectDivergence));
    context.attributes.emplace("path_missing", std::to_string(temporalGraph_.pathMissing));
    context.attributes.emplace("mapping_conflict",
                               std::to_string(temporalGraph_.mappingConflict));
    context.attributes.emplace("indeterminate", std::to_string(temporalGraph_.indeterminate));
    context.attributes.emplace("bounded_omitted",
                               std::to_string(temporalGraph_.boundedOmitted));
    context.attributes.emplace("transition_records",
                               std::to_string(temporalGraphTransitions_));
    context.attributes.emplace("positive_transition_records",
                               std::to_string(temporalGraphPositiveTransitions_));
    context.attributes.emplace("procfs_witness_relationship",
                               "corroborating_not_independent");
    context.attributes.emplace("filesystem_witness_relationship",
                               "separate_filesystem_state_view");
    context.attributes.emplace("graph_interpretation", "consistency_evidence_not_verdict");
    addObservation(temporalGraph_.positiveSeams > 0U ? Severity::Low : Severity::Info,
                   "temporal-graph",
                   "Temporal Consistency Graph checkpoint: evaluated " +
                       std::to_string(temporalGraph_.identitiesEvaluated) +
                       " exact identities; positive seams=" +
                       std::to_string(temporalGraph_.positiveSeams) +
                       "; indeterminate=" + std::to_string(temporalGraph_.indeterminate),
                   std::move(context));
}



void RescueApp::scanExecutableMemoryProvenanceState() {
    const ExecutableMemoryProvenanceSnapshot current =
        buildExecutableMemoryProvenanceContinuity(memoryMaps_, processes_, executableIdentity_);
    std::map<std::string, std::string> currentSignatures;
    std::map<std::string, ExecutableMemoryProvenanceState> currentStates;

    const auto addRelationAttributes = [](ObservationContext& context,
                                          const ExecutableMemoryProvenanceRelation& relation) {
        context.pid = relation.pid;
        context.attributes.emplace("start_time_ticks", std::to_string(relation.startTimeTicks));
        if (!relation.processName.empty()) {
            context.attributes.emplace("process_name", relation.processName);
        }
        if (!relation.executable.empty()) {
            context.attributes.emplace("executable", relation.executable);
        }
        context.attributes.emplace("memory_provenance_schema",
            std::to_string(kExecutableMemoryProvenanceSchemaVersion));
        context.attributes.emplace("memory_provenance_model", kExecutableMemoryProvenanceModel);
        context.attributes.emplace("invariant", kSuspiciousExecutableMemoryPrincipalInvariant);
        context.attributes.emplace("invariant_version",
            std::to_string(kSuspiciousExecutableMemoryPrincipalInvariantVersion));
        context.attributes.emplace("memory_provenance_state",
            executableMemoryProvenanceStateName(relation.state));
        context.attributes.emplace("executable_identity_state",
            executableIdentityStateName(relation.executableIdentityState));
        context.attributes.emplace("suspicious_mapping_count",
            std::to_string(relation.suspiciousMappings));
        context.attributes.emplace("non_jit_wx_count",
            std::to_string(relation.nonJitWritableExecutable));
        context.attributes.emplace("deleted_executable_count",
            std::to_string(relation.deletedExecutable));
        context.attributes.emplace("memfd_executable_count",
            std::to_string(relation.memfdExecutable));
        context.attributes.emplace("libffi_loaded", relation.libffiLoaded ? "true" : "false");
        context.attributes.emplace("glib_family_loaded",
            relation.glibFamilyLoaded ? "true" : "false");
        context.attributes.emplace("python_runtime",
            relation.pythonRuntime ? "true" : "false");
        context.attributes.emplace("ffi_trampoline_context",
            relation.plausibleFfiTrampolineContext ? "plausible_not_proven" : "not_attributed");
        context.attributes.emplace("memory_witness", relation.memoryWitness);
        context.attributes.emplace("principal_witness", relation.principalWitness);
        context.attributes.emplace("runtime_context_interpretation",
            relation.runtimeContextInterpretation);
        context.attributes.emplace("memory_provenance_interpretation", relation.interpretation);
        context.attributes.emplace("allocation_origin_proven", "false");
        context.attributes.emplace("benignity_verdict", "not_claimed");
        context.attributes.emplace("memory_provenance_reason", relation.reason);
    };

    for (const auto& [key, relation] : current.relations) {
        const std::string signature = executableMemoryProvenanceRelationSignature(relation);
        currentSignatures.emplace(key, signature);
        currentStates.emplace(key, relation.state);
        const auto previousSignature = executableMemoryProvenanceSignatures_.find(key);
        const auto previousState = executableMemoryProvenanceStates_.find(key);
        const bool firstSeen = previousSignature == executableMemoryProvenanceSignatures_.end();
        const bool changed = firstSeen || previousSignature->second != signature;
        if (!changed) continue;

        ExecutableMemoryProvenanceTransition transition =
            ExecutableMemoryProvenanceTransition::None;
        if (firstSeen) {
            if (executableMemoryProvenanceStateIsPositive(relation.state)) {
                transition = ExecutableMemoryProvenanceTransition::EnteredPrincipalDivergence;
            }
        } else if (previousState != executableMemoryProvenanceStates_.end()) {
            transition = classifyExecutableMemoryProvenanceTransition(
                previousState->second, relation.state, true);
        }
        if (transition == ExecutableMemoryProvenanceTransition::None) continue;

        ObservationContext context;
        addRelationAttributes(context, relation);
        context.attributes.emplace("memory_provenance_transition",
            executableMemoryProvenanceTransitionName(transition));
        if (previousState != executableMemoryProvenanceStates_.end()) {
            context.attributes.emplace("previous_memory_provenance_state",
                executableMemoryProvenanceStateName(previousState->second));
        }
        const bool positive =
            transition == ExecutableMemoryProvenanceTransition::EnteredPrincipalDivergence ||
            transition == ExecutableMemoryProvenanceTransition::PrincipalDivergenceChanged;
        addObservation(positive ? Severity::Medium : Severity::Info,
                       "memory-provenance",
                       "Executable-Memory Provenance " +
                           std::string(executableMemoryProvenanceTransitionName(transition)) +
                           " for PID " + std::to_string(relation.pid) + " [start=" +
                           std::to_string(relation.startTimeTicks) + "]: " + relation.reason,
                       std::move(context));
        ++executableMemoryProvenanceTransitions_;
        if (positive) ++executableMemoryProvenancePositiveTransitions_;
    }

    if (current.memoryCoverageComplete) {
        for (const auto& [key, previousState] : executableMemoryProvenanceStates_) {
            if (!executableMemoryProvenanceStateIsPositive(previousState) ||
                currentStates.find(key) != currentStates.end()) {
                continue;
            }
            const auto previousRelation = executableMemoryProvenance_.relations.find(key);
            if (previousRelation == executableMemoryProvenance_.relations.end()) continue;
            ObservationContext context;
            addRelationAttributes(context, previousRelation->second);
            context.attributes.emplace("memory_provenance_transition", "relation-ended");
            context.attributes.emplace("previous_memory_provenance_state",
                executableMemoryProvenanceStateName(previousState));
            addObservation(Severity::Info, "memory-provenance",
                "Executable-Memory Provenance relation-ended for PID " +
                    std::to_string(previousRelation->second.pid) + " [start=" +
                    std::to_string(previousRelation->second.startTimeTicks) +
                    "] without an observed coherent resolution",
                std::move(context));
            ++executableMemoryProvenanceTransitions_;
        }
    }

    executableMemoryProvenance_ = current;
    executableMemoryProvenanceSignatures_ = std::move(currentSignatures);
    executableMemoryProvenanceStates_ = std::move(currentStates);
}

void RescueApp::emitExecutableMemoryProvenanceCheckpoint() {
    ObservationContext context;
    context.attributes.emplace("memory_provenance_schema",
        std::to_string(kExecutableMemoryProvenanceSchemaVersion));
    context.attributes.emplace("memory_provenance_model", kExecutableMemoryProvenanceModel);
    context.attributes.emplace("invariant", kSuspiciousExecutableMemoryPrincipalInvariant);
    context.attributes.emplace("invariant_version",
        std::to_string(kSuspiciousExecutableMemoryPrincipalInvariantVersion));
    context.attributes.emplace("memory_provenance_checkpoint", "true");
    context.attributes.emplace("mappings_considered",
        std::to_string(executableMemoryProvenance_.mappingsConsidered));
    context.attributes.emplace("suspicious_mappings",
        std::to_string(executableMemoryProvenance_.suspiciousMappings));
    context.attributes.emplace("expected_jit_excluded",
        std::to_string(executableMemoryProvenance_.expectedJitExcluded));
    context.attributes.emplace("relations_evaluated",
        std::to_string(executableMemoryProvenance_.relationsEvaluated));
    context.attributes.emplace("coherent", std::to_string(executableMemoryProvenance_.coherent));
    context.attributes.emplace("principal_divergence",
        std::to_string(executableMemoryProvenance_.principalDivergence));
    context.attributes.emplace("indeterminate",
        std::to_string(executableMemoryProvenance_.indeterminate));
    context.attributes.emplace("plausible_ffi_context",
        std::to_string(executableMemoryProvenance_.plausibleFfiContext));
    context.attributes.emplace("bounded_omitted",
        std::to_string(executableMemoryProvenance_.boundedOmitted));
    context.attributes.emplace("memory_coverage_complete",
        executableMemoryProvenance_.memoryCoverageComplete ? "true" : "false");
    context.attributes.emplace("transition_records",
        std::to_string(executableMemoryProvenanceTransitions_));
    context.attributes.emplace("positive_transition_records",
        std::to_string(executableMemoryProvenancePositiveTransitions_));
    context.attributes.emplace("memory_witness", "collector-/proc/<pid>/maps");
    context.attributes.emplace("principal_witness", "executable-identity-v1");
    context.attributes.emplace("runtime_context_interpretation",
        "context_only_not_allocation_origin_proof");
    context.attributes.emplace("memory_provenance_interpretation",
        "provenance_coherence_evidence_not_benignity_verdict");
    context.attributes.emplace("allocation_origin_proven", "false");
    context.attributes.emplace("benignity_verdict", "not_claimed");
    addObservation(executableMemoryProvenance_.principalDivergence > 0U
                       ? Severity::Low : Severity::Info,
                   "memory-provenance",
                   "Executable-Memory Provenance checkpoint: relations=" +
                       std::to_string(executableMemoryProvenance_.relationsEvaluated) +
                       "; coherent=" + std::to_string(executableMemoryProvenance_.coherent) +
                       "; principal-divergence=" +
                       std::to_string(executableMemoryProvenance_.principalDivergence) +
                       "; indeterminate=" +
                       std::to_string(executableMemoryProvenance_.indeterminate),
                   std::move(context));
}

void RescueApp::scanExecutionProvenanceEpochState() {
    const ExecutionProvenanceEpochCandidateSnapshot candidates =
        buildExecutionProvenanceEpochCandidates(processes_, executableIdentity_,
                                                executableMemoryProvenance_, bootId_);
    const ExecutionProvenanceEpochSnapshot current = advanceExecutionProvenanceEpochs(
        candidates, executionProvenanceEpochHistory_, nextExecutionProvenanceEpochId_,
        nextObservationSequence_);

    const auto addEpochAttributes = [](ObservationContext& context,
                                       const ExecutionProvenanceEpochRecord& record) {
        const auto& candidate = record.candidate;
        context.pid = candidate.pid;
        if (candidate.uid >= 0) context.uid = candidate.uid;
        context.attributes.emplace("start_time_ticks",
                                   std::to_string(candidate.startTimeTicks));
        if (!candidate.processName.empty()) {
            context.attributes.emplace("process_name", candidate.processName);
        }
        if (!candidate.executable.empty()) {
            context.attributes.emplace("executable", candidate.executable);
        }
        if (!candidate.cgroup.empty()) context.attributes.emplace("cgroup", candidate.cgroup);
        if (!candidate.networkNamespace.empty()) {
            context.attributes.emplace("network_namespace", candidate.networkNamespace);
        }
        context.attributes.emplace("tracer_pid", std::to_string(candidate.tracerPid));
        context.attributes.emplace("boot_id", candidate.bootId);
        context.attributes.emplace("provenance_epoch_schema",
            std::to_string(kExecutionProvenanceEpochSchemaVersion));
        context.attributes.emplace("provenance_epoch_model", kExecutionProvenanceEpochModel);
        context.attributes.emplace("invariant", kExactPrincipalProvenanceEpochInvariant);
        context.attributes.emplace("invariant_version",
            std::to_string(kExactPrincipalProvenanceEpochInvariantVersion));
        context.attributes.emplace("provenance_epoch_id", std::to_string(record.epochId));
        context.attributes.emplace("provenance_epoch_revision", std::to_string(record.revision));
        context.attributes.emplace("provenance_epoch_state",
            executionProvenanceEpochStateName(candidate.state));
        context.attributes.emplace("provenance_condition",
            executionProvenanceConditionName(candidate.condition));
        context.attributes.emplace("executable_identity_state",
            executableIdentityStateName(candidate.executableIdentityState));
        context.attributes.emplace("memory_relation_observed",
            candidate.memoryRelationObserved ? "true" : "false");
        if (candidate.memoryRelationObserved) {
            context.attributes.emplace("memory_provenance_state",
                executableMemoryProvenanceStateName(candidate.memoryProvenanceState));
        }
        context.attributes.emplace("memory_coverage_complete",
            candidate.memoryCoverageComplete ? "true" : "false");
        context.attributes.emplace("memory_coverage_scope",
            "relation_local_observed_state_not_global_absence");
        context.attributes.emplace("global_memory_inventory_complete",
            candidate.globalMemoryInventoryComplete ? "true" : "false");
        context.attributes.emplace("context_coverage_complete",
            candidate.contextCoverageComplete ? "true" : "false");
        context.attributes.emplace("identity_witness", candidate.identityWitness);
        context.attributes.emplace("memory_witness", candidate.memoryWitness);
        context.attributes.emplace("context_witness", candidate.contextWitness);
        context.attributes.emplace("epoch_interpretation", candidate.epochInterpretation);
        context.attributes.emplace("authorization_interpretation",
            candidate.authorizationInterpretation);
        context.attributes.emplace("authorization_state", "not_implemented");
        context.attributes.emplace("memory_absence_claimed", "false");
        context.attributes.emplace("provenance_epoch_reason", candidate.reason);
    };

    for (const auto& transition : current.transitions) {
        const auto found = current.relations.find(transition.key);
        if (found == current.relations.end()) continue;
        ObservationContext context;
        addEpochAttributes(context, found->second);
        context.attributes.emplace("provenance_epoch_transition",
            executionProvenanceEpochTransitionName(transition.transition));
        context.attributes.emplace("previous_provenance_epoch_id",
            std::to_string(transition.previousEpochId));
        context.attributes.emplace("changed_components", transition.changedComponents);
        const bool coverageTransition =
            transition.transition == ExecutionProvenanceEpochTransition::BecameDegraded ||
            transition.transition == ExecutionProvenanceEpochTransition::CoverageRestored;
        const bool indeterminateTransition =
            transition.transition == ExecutionProvenanceEpochTransition::BecameIndeterminate ||
            transition.transition == ExecutionProvenanceEpochTransition::Reestablished;
        addObservation((coverageTransition || indeterminateTransition) ? Severity::Low
                                                                     : Severity::Info,
                       "provenance-epoch",
                       "Execution Provenance Epoch " +
                           std::string(executionProvenanceEpochTransitionName(
                               transition.transition)) +
                           " for PID " + std::to_string(transition.pid) + " [start=" +
                           std::to_string(transition.startTimeTicks) + "]: epoch " +
                           std::to_string(transition.previousEpochId) + " -> " +
                           std::to_string(transition.epochId) + "; changed=" +
                           transition.changedComponents,
                       std::move(context));
        ++executionProvenanceEpochTransitions_;
        if (coverageTransition) ++executionProvenanceEpochCoverageTransitions_;
        if (indeterminateTransition) ++executionProvenanceEpochIndeterminateTransitions_;
    }
    executionProvenanceEpoch_ = current;
}

void RescueApp::emitExecutionProvenanceEpochCheckpoint() {
    for (const auto& [key, record] : executionProvenanceEpoch_.relations) {
        (void)key;
        const auto& candidate = record.candidate;
        ObservationContext relationContext;
        relationContext.pid = candidate.pid;
        if (candidate.uid >= 0) relationContext.uid = candidate.uid;
        relationContext.attributes.emplace("start_time_ticks",
                                           std::to_string(candidate.startTimeTicks));
        relationContext.attributes.emplace("provenance_epoch_relation_checkpoint", "true");
        relationContext.attributes.emplace("provenance_epoch_relation_checkpoint_schema",
            std::to_string(kExecutionProvenanceEpochRelationCheckpointSchemaVersion));
        relationContext.attributes.emplace("provenance_epoch_relation_checkpoint_witness",
                                           kExecutionProvenanceEpochRelationCheckpointWitness);
        relationContext.attributes.emplace("provenance_epoch_schema",
            std::to_string(kExecutionProvenanceEpochSchemaVersion));
        relationContext.attributes.emplace("provenance_epoch_model",
                                           kExecutionProvenanceEpochModel);
        relationContext.attributes.emplace("invariant",
                                           kExactPrincipalProvenanceEpochInvariant);
        relationContext.attributes.emplace("invariant_version",
            std::to_string(kExactPrincipalProvenanceEpochInvariantVersion));
        relationContext.attributes.emplace("boot_id", candidate.bootId);
        relationContext.attributes.emplace("provenance_epoch_id",
                                           std::to_string(record.epochId));
        relationContext.attributes.emplace("provenance_epoch_revision",
                                           std::to_string(record.revision));
        relationContext.attributes.emplace("provenance_epoch_observer_start_sequence",
                                           std::to_string(record.observerStartSequence));
        relationContext.attributes.emplace("provenance_epoch_state",
            executionProvenanceEpochStateName(candidate.state));
        relationContext.attributes.emplace("provenance_condition",
            executionProvenanceConditionName(candidate.condition));
        if (!candidate.processName.empty()) {
            relationContext.attributes.emplace("process_name", candidate.processName);
        }
        if (!candidate.executable.empty()) {
            relationContext.attributes.emplace("executable", candidate.executable);
        }
        relationContext.attributes.emplace("epoch_binding",
                                           "boot-id+pid+start-time+epoch-id");
        relationContext.attributes.emplace("epoch_interpretation",
                                           candidate.epochInterpretation);
        relationContext.attributes.emplace("authorization_interpretation",
                                           candidate.authorizationInterpretation);
        relationContext.attributes.emplace("authorization_state", "not_implemented");
        relationContext.attributes.emplace("memory_absence_claimed", "false");
        relationContext.attributes.emplace("provenance_epoch_reason", candidate.reason);
        addObservation(candidate.state == ExecutionProvenanceEpochState::Indeterminate
                           ? Severity::Low : Severity::Info,
                       "provenance-epoch",
                       "Execution Provenance Epoch relation checkpoint for PID " +
                           std::to_string(candidate.pid) + " [start=" +
                           std::to_string(candidate.startTimeTicks) + "]: epoch " +
                           std::to_string(record.epochId) + ", revision " +
                           std::to_string(record.revision),
                       std::move(relationContext));
    }

    ObservationContext context;
    context.attributes.emplace("provenance_epoch_schema",
        std::to_string(kExecutionProvenanceEpochSchemaVersion));
    context.attributes.emplace("provenance_epoch_model", kExecutionProvenanceEpochModel);
    context.attributes.emplace("invariant", kExactPrincipalProvenanceEpochInvariant);
    context.attributes.emplace("invariant_version",
        std::to_string(kExactPrincipalProvenanceEpochInvariantVersion));
    context.attributes.emplace("provenance_epoch_checkpoint", "true");
    context.attributes.emplace("relations_evaluated",
        std::to_string(executionProvenanceEpoch_.relationsEvaluated));
    context.attributes.emplace("bound", std::to_string(executionProvenanceEpoch_.bound));
    context.attributes.emplace("degraded",
        std::to_string(executionProvenanceEpoch_.degraded));
    context.attributes.emplace("indeterminate",
        std::to_string(executionProvenanceEpoch_.indeterminate));
    context.attributes.emplace("divergent",
        std::to_string(executionProvenanceEpoch_.divergent));
    context.attributes.emplace("revised_relations",
        std::to_string(executionProvenanceEpoch_.revisedRelations));
    context.attributes.emplace("relations_ended",
        std::to_string(executionProvenanceEpoch_.relationsEnded));
    context.attributes.emplace("bounded_omitted",
        std::to_string(executionProvenanceEpoch_.boundedOmitted));
    context.attributes.emplace("next_epoch_id",
        std::to_string(executionProvenanceEpoch_.nextEpochId));
    context.attributes.emplace("transition_records",
        std::to_string(executionProvenanceEpochTransitions_));
    context.attributes.emplace("coverage_transition_records",
        std::to_string(executionProvenanceEpochCoverageTransitions_));
    context.attributes.emplace("indeterminate_transition_records",
        std::to_string(executionProvenanceEpochIndeterminateTransitions_));
    context.attributes.emplace("boot_id", bootId_);
    context.attributes.emplace("epoch_binding", "boot-id+pid+start-time+epoch-id");
    context.attributes.emplace("epoch_interpretation",
        "observer_version_not_complete_process_history");
    context.attributes.emplace("authorization_interpretation",
        "binding_primitive_not_authorization");
    context.attributes.emplace("authorization_state", "not_implemented");
    context.attributes.emplace("memory_absence_claimed", "false");
    addObservation(executionProvenanceEpoch_.indeterminate > 0U ? Severity::Low : Severity::Info,
                   "provenance-epoch",
                   "Execution Provenance Epoch checkpoint: relations=" +
                       std::to_string(executionProvenanceEpoch_.relationsEvaluated) +
                       "; bound=" + std::to_string(executionProvenanceEpoch_.bound) +
                       "; degraded=" + std::to_string(executionProvenanceEpoch_.degraded) +
                       "; indeterminate=" +
                       std::to_string(executionProvenanceEpoch_.indeterminate) +
                       "; divergent=" +
                       std::to_string(executionProvenanceEpoch_.divergent),
                   std::move(context));
}


void RescueApp::scanSensorPrincipalState() {
    const PipeWireGraphSnapshot graph = observePipeWireGraph();
    const DirectSensorHandleSnapshot direct = scanDirectSensorHandles(processes_);
    SensorPrincipalSnapshot current = buildSensorPrincipalSnapshot(
        graph, direct, processes_, executionProvenanceEpoch_);
    if (!current.graphComplete && !sensorPrincipal_.relations.empty()) {
        // A blind graph interval cannot prove that a previously active relation ended.
        // Carry only those prior relation identities as explicitly indeterminate continuity
        // hypotheses until a complete graph snapshot can re-establish or end them.
        for (const auto& [key, previousRelation] : sensorPrincipal_.relations) {
            SensorPrincipalRelation carried = previousRelation;
            carried.state = SensorPrincipalState::Indeterminate;
            carried.reason =
                "PipeWire graph coverage is incomplete; the previously active relation "
                "cannot currently be confirmed, changed, or ended";
            current.relations.emplace(key, std::move(carried));
        }
        current.relationsEvaluated = current.relations.size();
        current.indeterminate = current.relations.size();
        current.coherent = 0U;
        current.principalUnresolved = 0U;
        current.epochUnavailable = 0U;
    }
    const auto transitions = compareSensorPrincipalSnapshots(sensorPrincipal_, current);

    const auto addRelationAttributes = [](ObservationContext& context,
                                          const SensorPrincipalRelation& relation) {
        context.pid = relation.pid > 0 ? std::optional<int>(relation.pid) : std::nullopt;
        context.attributes.emplace("sensor_principal_schema",
                                   std::to_string(kSensorPrincipalSchemaVersion));
        context.attributes.emplace("sensor_principal_model", kSensorPrincipalModel);
        context.attributes.emplace("invariant", kPipeWireCapturePrincipalInvariant);
        context.attributes.emplace("invariant_version",
                                   std::to_string(kPipeWireCapturePrincipalInvariantVersion));
        context.attributes.emplace("sensor_class", sensorClassName(relation.sensorClass));
        context.attributes.emplace("sensor_principal_state",
                                   sensorPrincipalStateName(relation.state));
        context.attributes.emplace("stream_object_serial",
                                   std::to_string(relation.streamSerial));
        context.attributes.emplace("source_object_serial",
                                   std::to_string(relation.sourceSerial));
        context.attributes.emplace("link_object_serial",
                                   std::to_string(relation.linkSerial));
        if (relation.startTimeTicks != 0U) {
            context.attributes.emplace("start_time_ticks",
                                       std::to_string(relation.startTimeTicks));
        }
        if (relation.provenanceEpochId != 0U) {
            context.attributes.emplace("provenance_epoch_id",
                                       std::to_string(relation.provenanceEpochId));
            context.attributes.emplace("provenance_epoch_revision",
                                       std::to_string(relation.provenanceEpochRevision));
        }
        context.attributes.emplace("application_name", relation.applicationName);
        context.attributes.emplace("application_id", relation.applicationId);
        context.attributes.emplace("claimed_application_pid",
                                   std::to_string(relation.claimedApplicationPid));
        context.attributes.emplace("pipewire_secure_pid",
                                   std::to_string(relation.protocolSecurePid));
        context.attributes.emplace("pipewire_secure_uid",
                                   std::to_string(relation.protocolSecureUid));
        context.attributes.emplace("pipewire_security_label",
                                   relation.protocolSecurityLabel);
        context.attributes.emplace("application_pid_interpretation",
                                   "context_only_not_exact_principal_witness");
        context.attributes.emplace("pipewire_secure_pid_interpretation",
                                   "protocol_set_principal_witness_requiring_pid_start_reconciliation");
        context.attributes.emplace("process_name", relation.processName);
        context.attributes.emplace("executable", relation.executable);
        context.attributes.emplace("media_class", relation.mediaClass);
        context.attributes.emplace("media_role", relation.mediaRole);
        context.attributes.emplace("source_media_class", relation.sourceMediaClass);
        context.attributes.emplace("source_device_api", relation.sourceDeviceApi);
        context.attributes.emplace("source_device_form_factor",
                                   relation.sourceDeviceFormFactor);
        context.attributes.emplace("source_device_description",
                                   relation.sourceDeviceDescription);
        context.attributes.emplace("source_device_path", relation.sourceDevicePath);
        context.attributes.emplace("stream_state",
                                   mediaGraphObjectStateName(relation.streamState));
        context.attributes.emplace("source_state",
                                   mediaGraphObjectStateName(relation.sourceState));
        context.attributes.emplace("link_state",
                                   mediaGraphLinkStateName(relation.linkState));
        context.attributes.emplace("graph_witness", relation.graphWitness);
        context.attributes.emplace("principal_witness", relation.principalWitness);
        context.attributes.emplace("epoch_witness", relation.epochWitness);
        context.attributes.emplace("sensor_interpretation",
                                   "active_pipewire_graph_relation_not_media_content_proof");
        context.attributes.emplace("pipewire_registry_visibility",
                                   "observer_permitted_view_not_global_guarantee");
        context.attributes.emplace("audio_capture_subtype",
                                   "microphone_vs_monitor_not_claimed_without_explicit_source_evidence");
        context.attributes.emplace("authorization_state", "not_implemented");
        context.attributes.emplace("intent_attribution", "not_claimed");
        context.attributes.emplace("media_content_captured", "false");
        context.attributes.emplace("direct_device_bypass_excluded", "false");
        context.attributes.emplace("reason", relation.reason);
    };

    for (const auto& transition : transitions) {
        const auto currentRelation = current.relations.find(transition.key);
        const auto previousRelation = sensorPrincipal_.relations.find(transition.key);
        ObservationContext context;
        if (currentRelation != current.relations.end()) {
            addRelationAttributes(context, currentRelation->second);
        } else if (previousRelation != sensorPrincipal_.relations.end()) {
            addRelationAttributes(context, previousRelation->second);
        }
        context.attributes.emplace("sensor_transition",
                                   sensorPrincipalTransitionName(transition.transition));
        context.attributes.emplace("previous_sensor_principal_state",
                                   sensorPrincipalStateName(transition.previousState));
        context.attributes.emplace("previous_provenance_epoch_id",
                                   std::to_string(transition.previousEpochId));
        const bool principalChange = transition.transition ==
            SensorPrincipalTransition::SensorPrincipalChanged;
        addObservation(principalChange ? Severity::Low : Severity::Info,
                       "sensor-principal",
                       "Sensor-to-Principal " +
                           std::string(sensorPrincipalTransitionName(transition.transition)) +
                           " for " + sensorClassName(transition.sensorClass) +
                           (transition.pid > 0 ? " PID " + std::to_string(transition.pid) : ""),
                       std::move(context));
        ++sensorPrincipalTransitions_;
        if (principalChange) ++sensorPrincipalChangeTransitions_;
    }

    const std::string backendSignature = canonicalFrame({
        "sensor-backend-signature-v2",
        current.graphAvailable ? "available" : "unavailable",
        current.graphComplete ? "complete" : "incomplete",
        current.graphTimedOut ? "timeout" : "no-timeout",
        current.graphReason,
        current.directHandleCoverageComplete ? "direct-complete" : "direct-incomplete",
        std::to_string(current.pipeWireCoverageFailures),
        std::to_string(current.directHandleIdentityUnresolved),
        std::to_string(current.relationKeyCollisions)
    });
    if (backendSignature != sensorBackendSignature_) {
        ObservationContext context;
        context.attributes.emplace("sensor_principal_schema",
                                   std::to_string(kSensorPrincipalSchemaVersion));
        context.attributes.emplace("sensor_principal_model", kSensorPrincipalModel);
        context.attributes.emplace("invariant", kPipeWireCapturePrincipalInvariant);
        context.attributes.emplace("pipewire_backend_available",
                                   current.graphAvailable ? "true" : "false");
        context.attributes.emplace("pipewire_graph_complete",
                                   current.graphComplete ? "true" : "false");
        context.attributes.emplace("pipewire_graph_timed_out",
                                   current.graphTimedOut ? "true" : "false");
        context.attributes.emplace("direct_device_handle_coverage_complete",
                                   current.directHandleCoverageComplete ? "true" : "false");
        context.attributes.emplace("pipewire_coverage_failures",
                                   std::to_string(current.pipeWireCoverageFailures));
        context.attributes.emplace("direct_handle_identity_unresolved",
                                   std::to_string(current.directHandleIdentityUnresolved));
        context.attributes.emplace("relation_key_collisions",
                                   std::to_string(current.relationKeyCollisions));
        context.attributes.emplace("backend_reason", current.graphReason);
        context.attributes.emplace("sensor_absence_claimed", "false");
        context.attributes.emplace("authorization_state", "not_implemented");
        addObservation(current.graphComplete ? Severity::Info : Severity::Low,
                       "sensor-principal",
                       "Sensor observer coverage changed: PipeWire graph " +
                           std::string(current.graphComplete ? "complete" : "incomplete") +
                           "; direct-device handle coverage " +
                           (current.directHandleCoverageComplete ? "complete" : "incomplete"),
                       std::move(context));
        sensorBackendSignature_ = backendSignature;
    }

    std::set<std::string> currentDirectKeys;
    for (const auto& handle : current.directHandles) {
        const std::string key = std::to_string(handle.pid) + ":" +
            std::to_string(handle.startTimeTicks) + ":" + sensorClassName(handle.sensorClass) +
            ":" + handle.devicePath;
        currentDirectKeys.insert(key);
        if (directSensorHandleKeys_.find(key) != directSensorHandleKeys_.end()) continue;
        ObservationContext context;
        context.pid = handle.pid;
        context.attributes.emplace("start_time_ticks", std::to_string(handle.startTimeTicks));
        context.attributes.emplace("inventory_start_time_ticks",
                                   std::to_string(handle.inventoryStartTimeTicks));
        context.attributes.emplace("sensor_class", sensorClassName(handle.sensorClass));
        context.attributes.emplace("device_path", handle.devicePath);
        context.attributes.emplace("direct_device_handle", "true");
        context.attributes.emplace("direct_device_interpretation",
                                   "open_handle_not_streaming_or_content_proof");
        context.attributes.emplace("direct_handle_exact_identity",
                                   handle.identityValidated ? "pid-generation-validated" : "unresolved");
        context.attributes.emplace("direct_handle_identity_reason", handle.identityReason);
        context.attributes.emplace("pipewire_bypass_context", "possible_not_proven");
        context.attributes.emplace("authorization_state", "not_implemented");
        if (handle.identityValidated && handle.startTimeTicks != 0U) {
            const auto epoch = executionProvenanceEpoch_.relations.find(
                std::to_string(handle.pid) + ":" + std::to_string(handle.startTimeTicks));
            if (epoch != executionProvenanceEpoch_.relations.end()) {
                context.attributes.emplace("provenance_epoch_id",
                                           std::to_string(epoch->second.epochId));
                context.attributes.emplace("provenance_epoch_revision",
                                           std::to_string(epoch->second.revision));
            }
        }
        addObservation(Severity::Info, "sensor-principal",
                       "Direct sensor-device handle observed for PID " +
                           std::to_string(handle.pid) + ": " + handle.devicePath,
                       std::move(context));
    }
    if (current.directHandleCoverageComplete) {
        for (const auto& key : directSensorHandleKeys_) {
            if (currentDirectKeys.find(key) != currentDirectKeys.end()) continue;
            addObservation(Severity::Info, "sensor-principal",
                           "Direct sensor-device handle relation ended: " + key,
                           {{}, {}, {}, {{"direct_sensor_handle_transition", "ended"},
                                         {"direct_device_interpretation",
                                          "open_handle_not_streaming_or_content_proof"}}});
        }
    }
    directSensorHandleKeys_ = std::move(currentDirectKeys);
    sensorPrincipal_ = current;
}

void RescueApp::emitSensorPrincipalCheckpoint() {
    ObservationContext context;
    context.attributes.emplace("sensor_principal_schema",
                               std::to_string(kSensorPrincipalSchemaVersion));
    context.attributes.emplace("sensor_principal_model", kSensorPrincipalModel);
    context.attributes.emplace("invariant", kPipeWireCapturePrincipalInvariant);
    context.attributes.emplace("invariant_version",
                               std::to_string(kPipeWireCapturePrincipalInvariantVersion));
    context.attributes.emplace("sensor_principal_checkpoint", "true");
    context.attributes.emplace("pipewire_backend_available",
                               sensorPrincipal_.graphAvailable ? "true" : "false");
    context.attributes.emplace("pipewire_graph_complete",
                               sensorPrincipal_.graphComplete ? "true" : "false");
    context.attributes.emplace("pipewire_graph_timed_out",
                               sensorPrincipal_.graphTimedOut ? "true" : "false");
    context.attributes.emplace("direct_device_handle_coverage_complete",
                               sensorPrincipal_.directHandleCoverageComplete ? "true" : "false");
    context.attributes.emplace("active_capture_links_considered",
                               std::to_string(sensorPrincipal_.activeCaptureLinksConsidered));
    context.attributes.emplace("relations_evaluated",
                               std::to_string(sensorPrincipal_.relationsEvaluated));
    context.attributes.emplace("coherent", std::to_string(sensorPrincipal_.coherent));
    context.attributes.emplace("principal_unresolved",
                               std::to_string(sensorPrincipal_.principalUnresolved));
    context.attributes.emplace("epoch_unavailable",
                               std::to_string(sensorPrincipal_.epochUnavailable));
    context.attributes.emplace("indeterminate",
                               std::to_string(sensorPrincipal_.indeterminate));
    context.attributes.emplace("direct_handles_observed",
                               std::to_string(sensorPrincipal_.directHandlesObserved));
    context.attributes.emplace("direct_handle_identity_unresolved",
                               std::to_string(sensorPrincipal_.directHandleIdentityUnresolved));
    context.attributes.emplace("pipewire_coverage_failures",
                               std::to_string(sensorPrincipal_.pipeWireCoverageFailures));
    context.attributes.emplace("relation_key_collisions",
                               std::to_string(sensorPrincipal_.relationKeyCollisions));
    context.attributes.emplace("bounded_omitted",
                               std::to_string(sensorPrincipal_.boundedOmitted));
    context.attributes.emplace("transition_records",
                               std::to_string(sensorPrincipalTransitions_));
    context.attributes.emplace("principal_change_transition_records",
                               std::to_string(sensorPrincipalChangeTransitions_));
    context.attributes.emplace("backend_reason", sensorPrincipal_.graphReason);
    context.attributes.emplace("graph_witness", "pipewire-native-registry+node+link");
    context.attributes.emplace("principal_witness",
                               "pipewire.sec.pid(protocol-set)+/proc-start-pre-post+exact-process-inventory");
    context.attributes.emplace("epoch_witness", "execution-provenance-epoch-v1");
    context.attributes.emplace("sensor_interpretation",
                               "active_pipewire_graph_relation_not_media_content_proof");
    context.attributes.emplace("pipewire_registry_visibility",
                               "observer_permitted_view_not_global_guarantee");
    context.attributes.emplace("audio_capture_subtype",
                               "microphone_vs_monitor_not_claimed_without_explicit_source_evidence");
    context.attributes.emplace("direct_device_interpretation",
                               "open_handle_not_streaming_or_content_proof");
    context.attributes.emplace("sensor_absence_claimed", "false");
    context.attributes.emplace("intent_attribution", "not_claimed");
    context.attributes.emplace("authorization_state", "not_implemented");
    context.attributes.emplace("media_content_captured", "false");
    context.attributes.emplace("direct_device_bypass_excluded", "false");
    addObservation(Severity::Info, "sensor-principal",
                   "Sensor-to-Principal checkpoint: active-links=" +
                       std::to_string(sensorPrincipal_.activeCaptureLinksConsidered) +
                       "; relations=" + std::to_string(sensorPrincipal_.relationsEvaluated) +
                       "; coherent=" + std::to_string(sensorPrincipal_.coherent) +
                       "; unresolved=" +
                       std::to_string(sensorPrincipal_.principalUnresolved) +
                       "; epoch-unavailable=" +
                       std::to_string(sensorPrincipal_.epochUnavailable),
                   std::move(context));
}

void RescueApp::scanPersistenceTransitionCoherenceState() {
    const SystemdServiceDeclarationSnapshot declarations =
        scanSystemdServiceDeclarations();
    const PersistenceTransitionCoherenceSnapshot current =
        buildPersistenceTransitionCoherence(declarations, processes_, executableIdentity_);
    std::map<std::string, std::string> currentSignatures;
    std::map<std::string, PersistenceCoherenceState> currentStates;

    const auto addRelationAttributes = [](ObservationContext& context,
                                          const PersistenceCoherenceRelation& relation) {
        if (relation.pid > 0) context.pid = relation.pid;
        if (relation.startTimeTicks > 0U) {
            context.attributes.emplace("start_time_ticks",
                                       std::to_string(relation.startTimeTicks));
        }
        if (!relation.processName.empty()) {
            context.attributes.emplace("process_name", relation.processName);
        }
        if (!relation.processExecutable.empty()) {
            context.attributes.emplace("process_executable", relation.processExecutable);
        }
        if (!relation.cgroup.empty()) context.attributes.emplace("cgroup", relation.cgroup);
        context.attributes.emplace("coherence_schema",
            std::to_string(kPersistenceTransitionCoherenceSchemaVersion));
        context.attributes.emplace("coherence_model", kPersistenceTransitionCoherenceModel);
        context.attributes.emplace("invariant", kSystemdServiceExecCoherenceInvariant);
        context.attributes.emplace("invariant_version",
            std::to_string(kSystemdServiceExecCoherenceInvariantVersion));
        context.attributes.emplace("systemd_unit", relation.unitName);
        context.attributes.emplace("unit_path", relation.unitPath);
        if (!relation.declaredExecutable.empty()) {
            context.attributes.emplace("declared_executable", relation.declaredExecutable);
        }
        context.attributes.emplace("coherence_state",
            persistenceCoherenceStateName(relation.state));
        context.attributes.emplace("declaration_witness", relation.declarationWitness);
        context.attributes.emplace("target_object_witness", relation.targetObjectWitness);
        context.attributes.emplace("runtime_witness", relation.runtimeWitness);
        context.attributes.emplace("executable_witness", relation.executableWitness);
        context.attributes.emplace("writer_identity_trusted",
            relation.writerIdentityTrusted ? "true" : "false");
        context.attributes.emplace("coherence_interpretation", relation.interpretation);
        context.attributes.emplace("causal_attribution", "not_claimed");
        if (relation.targetObjectObserved) {
            context.attributes.emplace("declared_target_object",
                fileObjectIdentityLabel(relation.targetObject));
        } else if (relation.targetMissing) {
            context.attributes.emplace("declared_target_object", "missing");
        } else {
            context.attributes.emplace("declared_target_object", "unavailable");
        }
        std::string mapped;
        for (const auto& object : relation.mappedObjects) {
            if (!mapped.empty()) mapped += ',';
            mapped += fileObjectIdentityLabel(object);
        }
        context.attributes.emplace("mapped_objects",
            mapped.empty() ? "unavailable" : mapped);
        context.attributes.emplace("coherence_reason", relation.reason);
    };

    for (const auto& entry : current.relations) {
        const std::string& key = entry.first;
        const PersistenceCoherenceRelation& relation = entry.second;
        const std::string signature = persistenceCoherenceRelationSignature(relation);
        currentSignatures.emplace(key, signature);
        currentStates.emplace(key, relation.state);

        const auto previousSignature = persistenceCoherenceSignatures_.find(key);
        const auto previousState = persistenceCoherenceStates_.find(key);
        const bool firstSeen = previousSignature == persistenceCoherenceSignatures_.end();
        const bool changed = firstSeen || previousSignature->second != signature;
        if (!changed) continue;

        PersistenceCoherenceTransition transition = PersistenceCoherenceTransition::None;
        if (firstSeen) {
            if (persistenceCoherenceStateIsPositive(relation.state)) {
                transition = PersistenceCoherenceTransition::EnteredSeam;
            }
        } else if (previousState != persistenceCoherenceStates_.end()) {
            transition = classifyPersistenceCoherenceTransition(
                previousState->second, relation.state,
                previousSignature->second != signature);
        }
        if (transition == PersistenceCoherenceTransition::None) continue;

        ObservationContext context;
        addRelationAttributes(context, relation);
        context.attributes.emplace("coherence_transition",
                                   persistenceCoherenceTransitionName(transition));
        if (previousState != persistenceCoherenceStates_.end()) {
            context.attributes.emplace("previous_coherence_state",
                persistenceCoherenceStateName(previousState->second));
        }
        const bool positiveTransition =
            transition == PersistenceCoherenceTransition::EnteredSeam ||
            transition == PersistenceCoherenceTransition::ChangedSeam;
        addObservation(positiveTransition ? Severity::Medium : Severity::Info,
                       "persistence-coherence",
                       "Persistence Transition Coherence " +
                           std::string(persistenceCoherenceTransitionName(transition)) +
                           " for " + relation.unitName +
                           (relation.pid > 0 ? " / PID " + std::to_string(relation.pid) : "") +
                           ": " + relation.reason,
                       std::move(context));
        ++persistenceCoherenceTransitions_;
        if (positiveTransition) ++persistenceCoherencePositiveTransitions_;
    }

    for (const auto& previousEntry : persistenceCoherenceStates_) {
        if (!persistenceCoherenceStateIsPositive(previousEntry.second) ||
            currentStates.find(previousEntry.first) != currentStates.end()) {
            continue;
        }
        const auto oldRelation = persistenceCoherence_.relations.find(previousEntry.first);
        if (oldRelation == persistenceCoherence_.relations.end()) continue;
        ObservationContext context;
        addRelationAttributes(context, oldRelation->second);
        context.attributes.emplace("coherence_transition", "seam-relation-ended");
        context.attributes.emplace("previous_coherence_state",
            persistenceCoherenceStateName(previousEntry.second));
        context.attributes.emplace("relation_disposition",
                                   "ended_without_observed_coherent_resolution");
        addObservation(Severity::Info, "persistence-coherence",
                       "Persistence Transition Coherence seam relation ended for " +
                           oldRelation->second.unitName +
                           (oldRelation->second.pid > 0
                               ? " / PID " + std::to_string(oldRelation->second.pid) : "") +
                           "; this is not counted as a coherent resolution",
                       std::move(context));
        ++persistenceCoherenceTransitions_;
    }

    persistenceCoherence_ = current;
    persistenceCoherenceSignatures_ = std::move(currentSignatures);
    persistenceCoherenceStates_ = std::move(currentStates);
}

void RescueApp::emitPersistenceCoherenceCheckpoint() {
    ObservationContext context;
    context.attributes.emplace("coherence_schema",
        std::to_string(kPersistenceTransitionCoherenceSchemaVersion));
    context.attributes.emplace("coherence_model", kPersistenceTransitionCoherenceModel);
    context.attributes.emplace("invariant", kSystemdServiceExecCoherenceInvariant);
    context.attributes.emplace("invariant_version",
        std::to_string(kSystemdServiceExecCoherenceInvariantVersion));
    context.attributes.emplace("coherence_checkpoint", "true");
    context.attributes.emplace("declarations_considered",
        std::to_string(persistenceCoherence_.declarationsConsidered));
    context.attributes.emplace("declarations_supported",
        std::to_string(persistenceCoherence_.declarationsSupported));
    context.attributes.emplace("declarations_unsupported",
        std::to_string(persistenceCoherence_.declarationsUnsupported));
    context.attributes.emplace("runtime_matched",
        std::to_string(persistenceCoherence_.runtimeMatched));
    context.attributes.emplace("nodes", std::to_string(persistenceCoherence_.nodeCount));
    context.attributes.emplace("edges", std::to_string(persistenceCoherence_.edgeCount));
    context.attributes.emplace("coherent", std::to_string(persistenceCoherence_.coherent));
    context.attributes.emplace("positive_seams",
        std::to_string(persistenceCoherence_.positiveSeams));
    context.attributes.emplace("target_object_divergence",
        std::to_string(persistenceCoherence_.targetObjectDivergence));
    context.attributes.emplace("target_missing",
        std::to_string(persistenceCoherence_.targetMissing));
    context.attributes.emplace("mapping_conflict",
        std::to_string(persistenceCoherence_.mappingConflict));
    context.attributes.emplace("no_running_target",
        std::to_string(persistenceCoherence_.noRunningTarget));
    context.attributes.emplace("unsupported_declaration",
        std::to_string(persistenceCoherence_.unsupportedDeclaration));
    context.attributes.emplace("indeterminate",
        std::to_string(persistenceCoherence_.indeterminate));
    context.attributes.emplace("bounded_omitted",
        std::to_string(persistenceCoherence_.boundedOmitted));
    context.attributes.emplace("executable_identity_omitted",
        std::to_string(persistenceCoherence_.executableIdentityOmitted));
    context.attributes.emplace("transition_records",
        std::to_string(persistenceCoherenceTransitions_));
    context.attributes.emplace("positive_transition_records",
        std::to_string(persistenceCoherencePositiveTransitions_));
    context.attributes.emplace("precedence_visibility_complete",
        persistenceCoherence_.precedenceVisibilityComplete ? "true" : "false");
    context.attributes.emplace("declaration_witness",
                               "unprivileged-systemd-unit-file-parse");
    context.attributes.emplace("target_object_witness",
                               "unprivileged-filesystem-stat");
    context.attributes.emplace("runtime_witness",
                               "collector-/proc/<pid>/cgroup");
    context.attributes.emplace("writer_identity_trusted", "false");
    context.attributes.emplace("causal_attribution", "not_claimed");
    context.attributes.emplace("coherence_interpretation",
                               "coherence_evidence_not_causal_attribution");
    addObservation(persistenceCoherence_.positiveSeams > 0U ? Severity::Low : Severity::Info,
                   "persistence-coherence",
                   "Persistence Transition Coherence checkpoint: considered " +
                       std::to_string(persistenceCoherence_.declarationsConsidered) +
                       " systemd service declarations; positive seams=" +
                       std::to_string(persistenceCoherence_.positiveSeams) +
                       "; indeterminate=" +
                       std::to_string(persistenceCoherence_.indeterminate),
                   std::move(context));
}

void RescueApp::refreshPersistenceSurfaceCoverageState() {
    const auto watcherFailures = watcher_.failureDetails();
    persistenceSurfaceCoverage_ = buildPersistenceSurfaceCoverageLedger(
        persistence_, watcher_.health(), watcherFailures);
}

void RescueApp::emitPersistenceSurfaceCoverageCheckpoint() {
    refreshPersistenceSurfaceCoverageState();

    for (const auto& record : persistenceSurfaceCoverage_.records) {
        ObservationContext row;
        row.attributes.emplace("persistence_surface_coverage_record", "true");
        row.attributes.emplace("coverage_schema",
            std::to_string(kPersistenceSurfaceCoverageSchemaVersion));
        row.attributes.emplace("coverage_model", kPersistenceSurfaceCoverageModel);
        row.attributes.emplace("invariant", kPersistenceSurfaceCoverageInvariant);
        row.attributes.emplace("coverage_state",
            persistenceSurfaceCoverageStateName(record.state));
        row.attributes.emplace("surface_path", record.path);
        row.attributes.emplace("surface_category", record.category);
        row.attributes.emplace("recursive", record.recursive ? "true" : "false");
        row.attributes.emplace("entries_observed", std::to_string(record.entriesObserved));
        row.attributes.emplace("errors_observed", std::to_string(record.errorsObserved));
        row.attributes.emplace("coverage_reason", record.reason);
        row.attributes.emplace("persistence_absence_claimed", "false");
        row.attributes.emplace("coverage_interpretation",
                               "surface_access_evidence_not_persistence_absence");
        const bool limited = record.state == PersistenceSurfaceCoverageState::Inaccessible ||
            record.state == PersistenceSurfaceCoverageState::Unsupported ||
            record.state == PersistenceSurfaceCoverageState::Bounded ||
            record.state == PersistenceSurfaceCoverageState::Indeterminate;
        addObservation(limited ? Severity::Low : Severity::Info,
                       "persistence-surface-coverage",
                       "Persistence surface " + record.category + " " + record.path +
                           " coverage=" + persistenceSurfaceCoverageStateName(record.state) +
                           ": " + record.reason,
                       std::move(row));
    }

    ObservationContext context;
    context.attributes.emplace("persistence_surface_coverage_checkpoint", "true");
    context.attributes.emplace("coverage_schema",
        std::to_string(kPersistenceSurfaceCoverageSchemaVersion));
    context.attributes.emplace("coverage_model", kPersistenceSurfaceCoverageModel);
    context.attributes.emplace("invariant", kPersistenceSurfaceCoverageInvariant);
    context.attributes.emplace("inventory_surfaces",
        std::to_string(persistenceSurfaceCoverage_.inventorySurfaces));
    context.attributes.emplace("watcher_planes",
        std::to_string(persistenceSurfaceCoverage_.watcherPlanes));
    context.attributes.emplace("observed", std::to_string(persistenceSurfaceCoverage_.observed));
    context.attributes.emplace("supported", std::to_string(persistenceSurfaceCoverage_.supported));
    context.attributes.emplace("inaccessible", std::to_string(persistenceSurfaceCoverage_.inaccessible));
    context.attributes.emplace("unsupported", std::to_string(persistenceSurfaceCoverage_.unsupported));
    context.attributes.emplace("bounded", std::to_string(persistenceSurfaceCoverage_.bounded));
    context.attributes.emplace("indeterminate", std::to_string(persistenceSurfaceCoverage_.indeterminate));
    context.attributes.emplace("entries_observed",
        std::to_string(persistenceSurfaceCoverage_.entriesObserved));
    context.attributes.emplace("errors_observed",
        std::to_string(persistenceSurfaceCoverage_.errorsObserved));
    context.attributes.emplace("inventory_coverage_complete",
        persistenceSurfaceCoverage_.inventoryCoverageComplete ? "true" : "false");
    context.attributes.emplace("watcher_coverage_complete",
        persistenceSurfaceCoverage_.watcherCoverageComplete ? "true" : "false");
    context.attributes.emplace("negative_claim_prerequisites_complete",
        persistenceSurfaceCoverage_.negativeClaimComplete ? "true" : "false");
    context.attributes.emplace("persistence_absence_claimed", "false");
    context.attributes.emplace("collector_surface_witness",
                               "collector-existing-persistence-inventory-access-metadata");
    context.attributes.emplace("event_watch_witness",
                               "unprivileged-inotify-watch-health");
    context.attributes.emplace("coverage_interpretation",
                               "surface_access_evidence_not_persistence_absence");

    const std::size_t limited = persistenceSurfaceCoverage_.inaccessible +
        persistenceSurfaceCoverage_.unsupported + persistenceSurfaceCoverage_.bounded +
        persistenceSurfaceCoverage_.indeterminate;
    addObservation(limited == 0U ? Severity::Info : Severity::Low,
                   "persistence-surface-coverage",
                   "Persistence Surface Coverage Ledger checkpoint: inventory surfaces=" +
                       std::to_string(persistenceSurfaceCoverage_.inventorySurfaces) +
                       "; observed=" + std::to_string(persistenceSurfaceCoverage_.observed) +
                       "; supported=" + std::to_string(persistenceSurfaceCoverage_.supported) +
                       "; inaccessible=" + std::to_string(persistenceSurfaceCoverage_.inaccessible) +
                       "; unsupported=" + std::to_string(persistenceSurfaceCoverage_.unsupported) +
                       "; bounded=" + std::to_string(persistenceSurfaceCoverage_.bounded) +
                       "; indeterminate=" + std::to_string(persistenceSurfaceCoverage_.indeterminate),
                   std::move(context));
}


void RescueApp::scanResourceMeterInventoryState() {
    ResourceMeterInventory current;
    if (collectorSnapshot_) {
        current = collectorSnapshot_->resourceMeters;
    } else {
        current = collectResourceMeterInventory(processes_);
        if (resourceMeters_.sampledUnixMs > 0) {
            deriveResourceMeterDeltaWindow(resourceMeters_, current);
        }
    }

    std::string validationError;
    if (!validateResourceMeterInventory(current, validationError)) {
        ObservationContext context;
        context.attributes.emplace("resource_meter_inventory_checkpoint", "true");
        context.attributes.emplace("meter_schema",
                                   std::to_string(kResourceMeterInventorySchemaVersion));
        context.attributes.emplace("meter_model", kResourceMeterInventoryModel);
        context.attributes.emplace("coverage_state", "indeterminate");
        context.attributes.emplace("coverage_reason", validationError);
        context.attributes.emplace("resource_reconciliation", "not_implemented");
        context.attributes.emplace("residual_calculation", "not_implemented");
        context.attributes.emplace("malware_classification", "not_implemented");
        context.attributes.emplace("accounting_trust", "not_implemented");
        addObservation(Severity::Low, "resource-meter-coverage",
                       "RIVET Resource Meter Inventory validation failed: " + validationError,
                       std::move(context));
        return;
    }

    const auto nowUnixMs = std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
    const std::string freshness = resourceMeterFreshnessState(current, nowUnixMs);
    if (freshness != resourceMeterFreshnessState_) {
        if (!resourceMeterFreshnessState_.empty()) {
            ObservationContext freshnessContext;
            freshnessContext.attributes.emplace("resource_meter_freshness_transition", "true");
            freshnessContext.attributes.emplace("previous_freshness", resourceMeterFreshnessState_);
            freshnessContext.attributes.emplace("current_freshness", freshness);
            freshnessContext.attributes.emplace("sampled_unix_ms", std::to_string(current.sampledUnixMs));
            freshnessContext.attributes.emplace("sample_age_ms",
                std::to_string(std::max<std::int64_t>(0, nowUnixMs - current.sampledUnixMs)));
            freshnessContext.attributes.emplace("malware_classification", "not_implemented");
            addObservation(freshness == "fresh" ? Severity::Info : Severity::Low,
                           "resource-meter-delta",
                           "RIVET resource-meter sample freshness changed from " +
                               resourceMeterFreshnessState_ + " to " + freshness,
                           std::move(freshnessContext));
        }
        resourceMeterFreshnessState_ = freshness;
    }

    const bool newSample = current.sampledUnixMs != lastResourceMeterSampledUnixMs_;
    if (newSample && current.deltaWindowReady) {
        ++resourceMeterDeltaWindows_;
        resourceMeterResetOrWrapTransitions_ += current.resetOrWrapValues;
        const auto bindingCounts = countResourceMeterScopeDeltaBindingStates(current);
        const auto bindingCount = [&bindingCounts](ResourceMeterScopeDeltaBindingState state) {
            const auto iterator = bindingCounts.find(state);
            return iterator == bindingCounts.end() ? 0U : iterator->second;
        };
        ObservationContext deltaContext;
        deltaContext.attributes.emplace("resource_meter_delta_checkpoint", "true");
        deltaContext.attributes.emplace("meter_schema", std::to_string(kResourceMeterInventorySchemaVersion));
        deltaContext.attributes.emplace("meter_model", kResourceMeterInventoryModel);
        deltaContext.attributes.emplace("previous_sampled_unix_ms", std::to_string(current.previousSampledUnixMs));
        deltaContext.attributes.emplace("sampled_unix_ms", std::to_string(current.sampledUnixMs));
        deltaContext.attributes.emplace("delta_window_ms", std::to_string(current.deltaWindowMs));
        deltaContext.attributes.emplace("delta_values_compared", std::to_string(current.deltaValuesCompared));
        deltaContext.attributes.emplace("reset_or_wrap_values", std::to_string(current.resetOrWrapValues));
        deltaContext.attributes.emplace("gauge_changes", std::to_string(current.gaugeChanges));
        deltaContext.attributes.emplace("delta_omitted_values", std::to_string(current.deltaOmittedValues));
        deltaContext.attributes.emplace("sample_freshness", freshness);
        deltaContext.attributes.emplace("scope_delta_binding_stable_exact", std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::StableExact)));
        deltaContext.attributes.emplace("scope_delta_binding_no_live", std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds)));
        deltaContext.attributes.emplace("scope_delta_binding_principal_set_changed", std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::PrincipalSetChanged)));
        deltaContext.attributes.emplace("scope_delta_binding_attribution_unavailable", std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::AttributionUnavailable)));
        deltaContext.attributes.emplace("scope_delta_binding_not_applicable", std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::NotApplicable)));
        deltaContext.attributes.emplace("scope_delta_binding_not_comparable", std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::NotComparable)));
        deltaContext.attributes.emplace("stable_scope_delta_binding", "membership-at-both-endpoints-only");
        deltaContext.attributes.emplace("per_principal_delta_allocation", "not_implemented");
        deltaContext.attributes.emplace("resource_reconciliation", "not_implemented");
        deltaContext.attributes.emplace("residual_calculation", "not_implemented");
        deltaContext.attributes.emplace("malware_classification", "not_implemented");
        deltaContext.attributes.emplace("accounting_trust", "not_implemented");
        addObservation(current.resetOrWrapValues > 0U ? Severity::Low : Severity::Info,
                       "resource-meter-delta",
                       "RIVET meter delta window: " + std::to_string(current.deltaWindowMs) +
                           " ms; compared=" + std::to_string(current.deltaValuesCompared) +
                           "; reset-or-wrap=" + std::to_string(current.resetOrWrapValues) +
                           "; gauges-changed=" + std::to_string(current.gaugeChanges) +
                           "; stable-scope=" + std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::StableExact)) +
                           "; membership-changed=" + std::to_string(bindingCount(ResourceMeterScopeDeltaBindingState::PrincipalSetChanged)),
                       std::move(deltaContext));
        std::size_t resetDetails = 0U;
        for (const auto& record : current.records) {
            for (const auto& delta : record.deltas) {
                if (delta.state != ResourceMeterDeltaState::ResetOrWrap || resetDetails >= 32U) continue;
                ObservationContext resetContext;
                resetContext.attributes.emplace("resource_meter_counter_reset_or_wrap", "true");
                resetContext.attributes.emplace("meter_id", record.id);
                resetContext.attributes.emplace("meter_family", record.family);
                resetContext.attributes.emplace("counter_key", delta.key);
                resetContext.attributes.emplace("previous_value", std::to_string(delta.previousValue));
                resetContext.attributes.emplace("current_value", std::to_string(delta.currentValue));
                resetContext.attributes.emplace("cause", "reset-or-wrap-indeterminate");
                resetContext.attributes.emplace("entity_suspicion", "none");
                resetContext.attributes.emplace("malware_classification", "not_implemented");
                addObservation(Severity::Low, "resource-meter-delta",
                               "RIVET monotonic counter moved backward; reset versus wrap is indeterminate",
                               std::move(resetContext));
                ++resetDetails;
            }
        }
    } else if (newSample && current.deltaWindowBounded) {
        ObservationContext boundedContext;
        boundedContext.attributes.emplace("resource_meter_delta_checkpoint", "true");
        boundedContext.attributes.emplace("delta_window_bounded", "true");
        boundedContext.attributes.emplace("delta_window_ms", std::to_string(current.deltaWindowMs));
        boundedContext.attributes.emplace("maximum_delta_window_ms", std::to_string(kResourceMeterMaximumDeltaWindowMs));
        boundedContext.attributes.emplace("resource_reconciliation", "not_implemented");
        boundedContext.attributes.emplace("malware_classification", "not_implemented");
        addObservation(Severity::Low, "resource-meter-delta",
                       "RIVET meter samples are too far apart for a bounded consecutive delta; no delta claim made",
                       std::move(boundedContext));
    }
    if (newSample) lastResourceMeterSampledUnixMs_ = current.sampledUnixMs;

    const auto signatureFor = [](const ResourceMeterRecord& record) {
        return canonicalFrame({record.id, record.family, record.domain, record.source,
                               resourceMeterCoverageStateName(record.state), record.reason});
    };
    const auto addRecordAttributes = [](ObservationContext& context,
                                        const ResourceMeterRecord& record) {
        context.attributes.emplace("resource_meter_inventory_record", "true");
        context.attributes.emplace("meter_schema",
                                   std::to_string(kResourceMeterInventorySchemaVersion));
        context.attributes.emplace("meter_model", kResourceMeterInventoryModel);
        context.attributes.emplace("meter_id", record.id);
        context.attributes.emplace("meter_family", record.family);
        context.attributes.emplace("meter_domain", record.domain);
        context.attributes.emplace("meter_source", record.source);
        context.attributes.emplace("coverage_state",
                                   resourceMeterCoverageStateName(record.state));
        context.attributes.emplace("coverage_reason", record.reason);
        context.attributes.emplace("principal_set_id", record.principalSetId);
        context.attributes.emplace("scope_delta_binding_state", resourceMeterScopeDeltaBindingStateName(record.scopeDeltaBindingState));
        context.attributes.emplace("scope_delta_binding_principal_set_id", record.scopeDeltaBindingPrincipalSetId);
        context.attributes.emplace("scope_delta_binding_reason", record.scopeDeltaBindingReason);
        context.attributes.emplace("scope_delta_previous_principal_count", std::to_string(record.previousPrincipalCount));
        context.attributes.emplace("scope_delta_current_principal_count", std::to_string(record.currentPrincipalCount));
        context.attributes.emplace("per_principal_delta_allocation", "not_implemented");
        for (const auto& [key, value] : record.values) {
            context.attributes.emplace("meter_value_" + key, std::to_string(value));
        }
        context.attributes.emplace("resource_reconciliation", "not_implemented");
        context.attributes.emplace("residual_calculation", "not_implemented");
        context.attributes.emplace("malware_classification", "not_implemented");
        context.attributes.emplace("accounting_trust", "not_implemented");
        context.attributes.emplace("coverage_interpretation",
                                   kResourceMeterCoverageInterpretation);
    };

    std::map<std::string, std::string> signatures;
    for (const auto& record : current.records) {
        signatures.emplace(record.id, signatureFor(record));
        const auto previous = resourceMeterCoverageSignatures_.find(record.id);
        if (resourceMeterStateInitialized_ && previous != resourceMeterCoverageSignatures_.end() &&
            previous->second == signatures.at(record.id)) {
            continue;
        }
        ObservationContext row;
        addRecordAttributes(row, record);
        row.attributes.emplace("coverage_transition",
            resourceMeterStateInitialized_ ? "new-or-changed" : "initial");
        const bool limited = record.state == ResourceMeterCoverageState::Inaccessible ||
            record.state == ResourceMeterCoverageState::Bounded ||
            record.state == ResourceMeterCoverageState::Indeterminate;
        addObservation(limited ? Severity::Low : Severity::Info,
                       "resource-meter-coverage",
                       "RIVET meter " + record.id + " coverage=" +
                           resourceMeterCoverageStateName(record.state) + ": " + record.reason,
                       std::move(row));
    }

    if (resourceMeterStateInitialized_) {
        for (const auto& previous : resourceMeterCoverageSignatures_) {
            if (signatures.find(previous.first) != signatures.end()) continue;
            ObservationContext row;
            row.attributes.emplace("resource_meter_inventory_record", "true");
            row.attributes.emplace("meter_schema",
                                   std::to_string(kResourceMeterInventorySchemaVersion));
            row.attributes.emplace("meter_model", kResourceMeterInventoryModel);
            row.attributes.emplace("meter_id", previous.first);
            row.attributes.emplace("coverage_state", "removed-from-current-inventory");
            row.attributes.emplace("coverage_transition", "removed");
            row.attributes.emplace("meter_absence_claimed", "false");
            row.attributes.emplace("resource_reconciliation", "not_implemented");
            row.attributes.emplace("malware_classification", "not_implemented");
            row.attributes.emplace("coverage_interpretation",
                                   kResourceMeterCoverageInterpretation);
            addObservation(Severity::Info, "resource-meter-coverage",
                           "RIVET meter inventory record no longer present: " + previous.first +
                               "; this is not a resource-absence claim",
                           std::move(row));
        }
    }

    std::map<std::string, std::string> attributionSignatures;
    for (const auto& set : current.principalSets) {
        attributionSignatures.emplace(set.id, canonicalFrame({
            set.id, set.cgroup, set.source, resourceMeterPrincipalSetStateName(set.state),
            set.reason, std::to_string(set.omittedPrincipals),
            std::to_string(set.unresolvedMembers)}));
        const auto previous = resourceMeterAttributionSignatures_.find(set.id);
        if (resourceMeterAttributionStateInitialized_ &&
            previous != resourceMeterAttributionSignatures_.end() &&
            previous->second == attributionSignatures.at(set.id)) {
            continue;
        }
        ObservationContext attribution;
        attribution.attributes.emplace("resource_meter_principal_set", "true");
        attribution.attributes.emplace("principal_set_id", set.id);
        attribution.attributes.emplace("cgroup", set.cgroup);
        attribution.attributes.emplace("membership_source", set.source);
        attribution.attributes.emplace("attribution_state", resourceMeterPrincipalSetStateName(set.state));
        attribution.attributes.emplace("attribution_reason", set.reason);
        attribution.attributes.emplace("principal_count", std::to_string(set.principals.size()));
        attribution.attributes.emplace("omitted_principals", std::to_string(set.omittedPrincipals));
        attribution.attributes.emplace("unresolved_members", std::to_string(set.unresolvedMembers));
        attribution.attributes.emplace("attribution_transition",
            resourceMeterAttributionStateInitialized_ ? "new-or-changed" : "initial");
        attribution.attributes.emplace("quantitative_resource_allocation", "not_implemented");
        attribution.attributes.emplace("resource_causality", "not_claimed");
        attribution.attributes.emplace("semantic_bpf_attribution", "not_implemented");
        attribution.attributes.emplace("stable_scope_delta_binding", "derived-per-meter-window-not-per-principal-allocation");
        attribution.attributes.emplace("entity_suspicion", "none");
        const bool limited = set.state == ResourceMeterPrincipalSetState::Inaccessible ||
            set.state == ResourceMeterPrincipalSetState::Unsupported ||
            set.state == ResourceMeterPrincipalSetState::Bounded ||
            set.state == ResourceMeterPrincipalSetState::Indeterminate;
        addObservation(limited ? Severity::Low : Severity::Info,
                       "resource-meter-attribution",
                       "RIVET cgroup principal-set " + set.id + " attribution=" +
                           resourceMeterPrincipalSetStateName(set.state) +
                           "; principals=" + std::to_string(set.principals.size()) +
                           "; unresolved=" + std::to_string(set.unresolvedMembers),
                       std::move(attribution));
    }
    if (resourceMeterAttributionStateInitialized_) {
        for (const auto& previous : resourceMeterAttributionSignatures_) {
            if (attributionSignatures.find(previous.first) != attributionSignatures.end()) continue;
            ObservationContext attribution;
            attribution.attributes.emplace("resource_meter_principal_set", "true");
            attribution.attributes.emplace("principal_set_id", previous.first);
            attribution.attributes.emplace("attribution_state", "removed-from-current-inventory");
            attribution.attributes.emplace("attribution_transition", "removed");
            attribution.attributes.emplace("quantitative_resource_allocation", "not_implemented");
            attribution.attributes.emplace("resource_causality", "not_claimed");
            attribution.attributes.emplace("entity_suspicion", "none");
            addObservation(Severity::Info, "resource-meter-attribution",
                           "RIVET cgroup principal-set no longer present: " + previous.first +
                               "; this is not a resource-absence or process-causality claim",
                           std::move(attribution));
        }
    }
    if (!resourceMeterAttributionStateInitialized_ ||
        attributionSignatures != resourceMeterAttributionSignatures_) {
        if (resourceMeterAttributionStateInitialized_) ++resourceMeterAttributionTransitions_;
        resourceMeterAttributionSignatures_ = std::move(attributionSignatures);
        resourceMeterAttributionStateInitialized_ = true;
    }

    resourceMeters_ = current;

    if (!resourceMeterStateInitialized_ || signatures != resourceMeterCoverageSignatures_) {
        if (resourceMeterStateInitialized_) ++resourceMeterCoverageTransitions_;
        resourceMeterCoverageSignatures_ = std::move(signatures);
        resourceMeterStateInitialized_ = true;

        ObservationContext context;
        const auto counts = countResourceMeterCoverageStates(resourceMeters_);
        const auto count = [&counts](ResourceMeterCoverageState state) {
            const auto iterator = counts.find(state);
            return iterator == counts.end() ? 0U : iterator->second;
        };
        context.attributes.emplace("resource_meter_inventory_checkpoint", "true");
        context.attributes.emplace("meter_schema",
                                   std::to_string(kResourceMeterInventorySchemaVersion));
        context.attributes.emplace("meter_model", kResourceMeterInventoryModel);
        context.attributes.emplace("sampled_unix_ms", std::to_string(resourceMeters_.sampledUnixMs));
        context.attributes.emplace("sample_freshness", resourceMeterFreshnessState_);
        context.attributes.emplace("delta_window_ready", resourceMeters_.deltaWindowReady ? "true" : "false");
        context.attributes.emplace("delta_window_bounded", resourceMeters_.deltaWindowBounded ? "true" : "false");
        context.attributes.emplace("delta_window_ms", std::to_string(resourceMeters_.deltaWindowMs));
        context.attributes.emplace("delta_values_compared", std::to_string(resourceMeters_.deltaValuesCompared));
        context.attributes.emplace("reset_or_wrap_values", std::to_string(resourceMeters_.resetOrWrapValues));
        context.attributes.emplace("records", std::to_string(resourceMeters_.records.size()));
        context.attributes.emplace("omitted_records", std::to_string(resourceMeters_.omittedRecords));
        context.attributes.emplace("cgroups_considered", std::to_string(resourceMeters_.cgroupsConsidered));
        context.attributes.emplace("cgroups_sampled", std::to_string(resourceMeters_.cgroupsSampled));
        context.attributes.emplace("interfaces_considered", std::to_string(resourceMeters_.interfacesConsidered));
        context.attributes.emplace("interfaces_sampled", std::to_string(resourceMeters_.interfacesSampled));
        context.attributes.emplace("block_devices_considered", std::to_string(resourceMeters_.blockDevicesConsidered));
        context.attributes.emplace("block_devices_sampled", std::to_string(resourceMeters_.blockDevicesSampled));
        context.attributes.emplace("observed", std::to_string(count(ResourceMeterCoverageState::Observed)));
        context.attributes.emplace("supported", std::to_string(count(ResourceMeterCoverageState::Supported)));
        context.attributes.emplace("inaccessible", std::to_string(count(ResourceMeterCoverageState::Inaccessible)));
        context.attributes.emplace("unsupported", std::to_string(count(ResourceMeterCoverageState::Unsupported)));
        context.attributes.emplace("bounded", std::to_string(count(ResourceMeterCoverageState::Bounded)));
        context.attributes.emplace("indeterminate", std::to_string(count(ResourceMeterCoverageState::Indeterminate)));
        const auto attributionCounts = countResourceMeterPrincipalSetStates(resourceMeters_);
        const auto attributionCount = [&attributionCounts](ResourceMeterPrincipalSetState state) {
            const auto iterator = attributionCounts.find(state);
            return iterator == attributionCounts.end() ? 0U : iterator->second;
        };
        context.attributes.emplace("principal_sets", std::to_string(resourceMeters_.principalSets.size()));
        context.attributes.emplace("principal_sets_omitted", std::to_string(resourceMeters_.omittedPrincipalSets));
        context.attributes.emplace("attribution_transitions", std::to_string(resourceMeterAttributionTransitions_));
        context.attributes.emplace("principal_sets_exact", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Exact)));
        context.attributes.emplace("principal_sets_no_live", std::to_string(attributionCount(ResourceMeterPrincipalSetState::NoLivePrincipals)));
        context.attributes.emplace("principal_sets_inaccessible", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Inaccessible)));
        context.attributes.emplace("principal_sets_unsupported", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Unsupported)));
        context.attributes.emplace("principal_sets_bounded", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Bounded)));
        context.attributes.emplace("principal_sets_indeterminate", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Indeterminate)));
        context.attributes.emplace("attribution_assessment_complete", resourceMeters_.attributionAssessmentComplete ? "true" : "false");
        const auto scopeBindingCounts = countResourceMeterScopeDeltaBindingStates(resourceMeters_);
        const auto scopeBindingCount = [&scopeBindingCounts](ResourceMeterScopeDeltaBindingState state) {
            const auto iterator = scopeBindingCounts.find(state);
            return iterator == scopeBindingCounts.end() ? 0U : iterator->second;
        };
        context.attributes.emplace("scope_delta_binding_stable_exact", std::to_string(scopeBindingCount(ResourceMeterScopeDeltaBindingState::StableExact)));
        context.attributes.emplace("scope_delta_binding_no_live", std::to_string(scopeBindingCount(ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds)));
        context.attributes.emplace("scope_delta_binding_principal_set_changed", std::to_string(scopeBindingCount(ResourceMeterScopeDeltaBindingState::PrincipalSetChanged)));
        context.attributes.emplace("scope_delta_binding_attribution_unavailable", std::to_string(scopeBindingCount(ResourceMeterScopeDeltaBindingState::AttributionUnavailable)));
        context.attributes.emplace("scope_delta_binding_not_applicable", std::to_string(scopeBindingCount(ResourceMeterScopeDeltaBindingState::NotApplicable)));
        context.attributes.emplace("scope_delta_binding_not_comparable", std::to_string(scopeBindingCount(ResourceMeterScopeDeltaBindingState::NotComparable)));
        context.attributes.emplace("stable_scope_delta_binding", "membership-at-both-endpoints-only");
        context.attributes.emplace("per_principal_delta_allocation", "not_implemented");
        context.attributes.emplace("quantitative_resource_allocation", "not_implemented");
        context.attributes.emplace("resource_causality", "not_claimed");
        context.attributes.emplace("semantic_bpf_attribution", "not_implemented");
        context.attributes.emplace("assessment_complete", resourceMeters_.assessmentComplete ? "true" : "false");
        context.attributes.emplace("coverage_transitions", std::to_string(resourceMeterCoverageTransitions_));
        context.attributes.emplace("meter_absence_claimed", "false");
        context.attributes.emplace("resource_reconciliation", "not_implemented");
        context.attributes.emplace("residual_calculation", "not_implemented");
        context.attributes.emplace("malware_classification", "not_implemented");
        context.attributes.emplace("accounting_trust", "not_implemented");
        context.attributes.emplace("coverage_interpretation", kResourceMeterCoverageInterpretation);
        const bool limited = count(ResourceMeterCoverageState::Inaccessible) > 0U ||
            count(ResourceMeterCoverageState::Bounded) > 0U ||
            count(ResourceMeterCoverageState::Indeterminate) > 0U ||
            resourceMeters_.omittedRecords > 0U || !resourceMeters_.attributionAssessmentComplete;
        addObservation(limited ? Severity::Low : Severity::Info,
                       "resource-meter-coverage",
                       "RIVET Resource Meter Inventory checkpoint: records=" +
                           std::to_string(resourceMeters_.records.size()) +
                           "; observed=" + std::to_string(count(ResourceMeterCoverageState::Observed)) +
                           "; inaccessible=" + std::to_string(count(ResourceMeterCoverageState::Inaccessible)) +
                           "; bounded=" + std::to_string(count(ResourceMeterCoverageState::Bounded)) +
                           "; indeterminate=" + std::to_string(count(ResourceMeterCoverageState::Indeterminate)),
                       std::move(context));
    } else {
        resourceMeters_ = current; // refresh sampled counter values without inventing a coverage transition.
    }
}

void RescueApp::emitResourceMeterInventoryCheckpoint() {
    std::string validationError;
    if (!validateResourceMeterInventory(resourceMeters_, validationError)) {
        scanResourceMeterInventoryState();
        if (!validateResourceMeterInventory(resourceMeters_, validationError)) return;
    }

    for (const auto& record : resourceMeters_.records) {
        ObservationContext row;
        row.attributes.emplace("resource_meter_inventory_record", "true");
        row.attributes.emplace("resource_meter_checkpoint_record", "true");
        row.attributes.emplace("meter_schema",
                               std::to_string(kResourceMeterInventorySchemaVersion));
        row.attributes.emplace("meter_model", kResourceMeterInventoryModel);
        row.attributes.emplace("meter_id", record.id);
        row.attributes.emplace("meter_family", record.family);
        row.attributes.emplace("meter_domain", record.domain);
        row.attributes.emplace("meter_source", record.source);
        row.attributes.emplace("coverage_state", resourceMeterCoverageStateName(record.state));
        row.attributes.emplace("coverage_reason", record.reason);
        row.attributes.emplace("principal_set_id", record.principalSetId);
        row.attributes.emplace("scope_delta_binding_state", resourceMeterScopeDeltaBindingStateName(record.scopeDeltaBindingState));
        row.attributes.emplace("scope_delta_binding_principal_set_id", record.scopeDeltaBindingPrincipalSetId);
        row.attributes.emplace("scope_delta_binding_reason", record.scopeDeltaBindingReason);
        row.attributes.emplace("scope_delta_previous_principal_count", std::to_string(record.previousPrincipalCount));
        row.attributes.emplace("scope_delta_current_principal_count", std::to_string(record.currentPrincipalCount));
        row.attributes.emplace("per_principal_delta_allocation", "not_implemented");
        for (const auto& [key, value] : record.values) {
            row.attributes.emplace("meter_value_" + key, std::to_string(value));
        }
        row.attributes.emplace("resource_reconciliation", "not_implemented");
        row.attributes.emplace("residual_calculation", "not_implemented");
        row.attributes.emplace("malware_classification", "not_implemented");
        row.attributes.emplace("accounting_trust", "not_implemented");
        row.attributes.emplace("coverage_interpretation", kResourceMeterCoverageInterpretation);
        const bool limited = record.state == ResourceMeterCoverageState::Inaccessible ||
            record.state == ResourceMeterCoverageState::Bounded ||
            record.state == ResourceMeterCoverageState::Indeterminate;
        addObservation(limited ? Severity::Low : Severity::Info,
                       "resource-meter-coverage",
                       "RIVET meter checkpoint " + record.id + " coverage=" +
                           resourceMeterCoverageStateName(record.state),
                       std::move(row));
    }

    for (const auto& set : resourceMeters_.principalSets) {
        ObservationContext attribution;
        attribution.attributes.emplace("resource_meter_principal_set_checkpoint", "true");
        attribution.attributes.emplace("meter_schema", std::to_string(kResourceMeterInventorySchemaVersion));
        attribution.attributes.emplace("meter_model", kResourceMeterInventoryModel);
        attribution.attributes.emplace("principal_set_id", set.id);
        attribution.attributes.emplace("cgroup", set.cgroup);
        attribution.attributes.emplace("membership_source", set.source);
        attribution.attributes.emplace("attribution_state", resourceMeterPrincipalSetStateName(set.state));
        attribution.attributes.emplace("attribution_reason", set.reason);
        attribution.attributes.emplace("principal_count", std::to_string(set.principals.size()));
        attribution.attributes.emplace("omitted_principals", std::to_string(set.omittedPrincipals));
        attribution.attributes.emplace("unresolved_members", std::to_string(set.unresolvedMembers));
        std::string identities;
        for (const auto& principal : set.principals) {
            if (!identities.empty()) identities.push_back(',');
            identities += std::to_string(principal.pid) + ":" +
                          std::to_string(principal.startTimeTicks) + ":uid" +
                          std::to_string(principal.uid);
        }
        attribution.attributes.emplace("exact_principal_identities", identities);
        attribution.attributes.emplace("quantitative_resource_allocation", "not_implemented");
        attribution.attributes.emplace("resource_causality", "not_claimed");
        attribution.attributes.emplace("semantic_bpf_attribution", "not_implemented");
        attribution.attributes.emplace("entity_suspicion", "none");
        const bool limited = set.state == ResourceMeterPrincipalSetState::Inaccessible ||
            set.state == ResourceMeterPrincipalSetState::Unsupported ||
            set.state == ResourceMeterPrincipalSetState::Bounded ||
            set.state == ResourceMeterPrincipalSetState::Indeterminate;
        addObservation(limited ? Severity::Low : Severity::Info,
                       "resource-meter-attribution",
                       "RIVET cgroup principal-set checkpoint " + set.id + " state=" +
                           resourceMeterPrincipalSetStateName(set.state) +
                           "; principals=" + std::to_string(set.principals.size()) +
                           "; unresolved=" + std::to_string(set.unresolvedMembers),
                       std::move(attribution));
    }

    const auto counts = countResourceMeterCoverageStates(resourceMeters_);
    const auto count = [&counts](ResourceMeterCoverageState state) {
        const auto iterator = counts.find(state);
        return iterator == counts.end() ? 0U : iterator->second;
    };
    ObservationContext context;
    context.attributes.emplace("resource_meter_inventory_checkpoint", "true");
    context.attributes.emplace("meter_schema", std::to_string(kResourceMeterInventorySchemaVersion));
    context.attributes.emplace("meter_model", kResourceMeterInventoryModel);
    context.attributes.emplace("sampled_unix_ms", std::to_string(resourceMeters_.sampledUnixMs));
    context.attributes.emplace("records", std::to_string(resourceMeters_.records.size()));
    context.attributes.emplace("omitted_records", std::to_string(resourceMeters_.omittedRecords));
    context.attributes.emplace("cgroups_considered", std::to_string(resourceMeters_.cgroupsConsidered));
    context.attributes.emplace("cgroups_sampled", std::to_string(resourceMeters_.cgroupsSampled));
    context.attributes.emplace("interfaces_considered", std::to_string(resourceMeters_.interfacesConsidered));
    context.attributes.emplace("interfaces_sampled", std::to_string(resourceMeters_.interfacesSampled));
    context.attributes.emplace("block_devices_considered", std::to_string(resourceMeters_.blockDevicesConsidered));
    context.attributes.emplace("block_devices_sampled", std::to_string(resourceMeters_.blockDevicesSampled));
    context.attributes.emplace("observed", std::to_string(count(ResourceMeterCoverageState::Observed)));
    context.attributes.emplace("supported", std::to_string(count(ResourceMeterCoverageState::Supported)));
    context.attributes.emplace("inaccessible", std::to_string(count(ResourceMeterCoverageState::Inaccessible)));
    context.attributes.emplace("unsupported", std::to_string(count(ResourceMeterCoverageState::Unsupported)));
    context.attributes.emplace("bounded", std::to_string(count(ResourceMeterCoverageState::Bounded)));
    context.attributes.emplace("indeterminate", std::to_string(count(ResourceMeterCoverageState::Indeterminate)));
    const auto attributionCounts = countResourceMeterPrincipalSetStates(resourceMeters_);
    const auto attributionCount = [&attributionCounts](ResourceMeterPrincipalSetState state) {
        const auto iterator = attributionCounts.find(state);
        return iterator == attributionCounts.end() ? 0U : iterator->second;
    };
    context.attributes.emplace("principal_sets", std::to_string(resourceMeters_.principalSets.size()));
    context.attributes.emplace("principal_sets_omitted", std::to_string(resourceMeters_.omittedPrincipalSets));
    context.attributes.emplace("attribution_transitions", std::to_string(resourceMeterAttributionTransitions_));
    context.attributes.emplace("principal_sets_exact", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Exact)));
    context.attributes.emplace("principal_sets_no_live", std::to_string(attributionCount(ResourceMeterPrincipalSetState::NoLivePrincipals)));
    context.attributes.emplace("principal_sets_inaccessible", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Inaccessible)));
    context.attributes.emplace("principal_sets_unsupported", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Unsupported)));
    context.attributes.emplace("principal_sets_bounded", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Bounded)));
    context.attributes.emplace("principal_sets_indeterminate", std::to_string(attributionCount(ResourceMeterPrincipalSetState::Indeterminate)));
    context.attributes.emplace("attribution_assessment_complete", resourceMeters_.attributionAssessmentComplete ? "true" : "false");
    context.attributes.emplace("quantitative_resource_allocation", "not_implemented");
    context.attributes.emplace("resource_causality", "not_claimed");
    context.attributes.emplace("semantic_bpf_attribution", "not_implemented");
    context.attributes.emplace("assessment_complete", resourceMeters_.assessmentComplete ? "true" : "false");
    context.attributes.emplace("coverage_transitions", std::to_string(resourceMeterCoverageTransitions_));
    context.attributes.emplace("meter_absence_claimed", "false");
    context.attributes.emplace("resource_reconciliation", "not_implemented");
    context.attributes.emplace("residual_calculation", "not_implemented");
    context.attributes.emplace("malware_classification", "not_implemented");
    context.attributes.emplace("accounting_trust", "not_implemented");
    context.attributes.emplace("coverage_interpretation", kResourceMeterCoverageInterpretation);
    const bool limited = count(ResourceMeterCoverageState::Inaccessible) > 0U ||
        count(ResourceMeterCoverageState::Bounded) > 0U ||
        count(ResourceMeterCoverageState::Indeterminate) > 0U || resourceMeters_.omittedRecords > 0U ||
        !resourceMeters_.attributionAssessmentComplete;
    addObservation(limited ? Severity::Low : Severity::Info,
                   "resource-meter-coverage",
                   "RIVET Resource Meter Inventory report checkpoint: records=" +
                       std::to_string(resourceMeters_.records.size()) +
                       "; observed=" + std::to_string(count(ResourceMeterCoverageState::Observed)) +
                       "; bounded=" + std::to_string(count(ResourceMeterCoverageState::Bounded)) +
                       "; indeterminate=" + std::to_string(count(ResourceMeterCoverageState::Indeterminate)),
                   std::move(context));
}

void RescueApp::scanSocketState() {
    SocketSnapshot current;
    if (collectorSnapshot_) {
        current = collectorSnapshot_->sockets;
        socketOwnershipProcessView_ = collectorSnapshot_->processes;
    } else {
        socketOwnershipProcessView_ = scanProcesses();
        current = scanSockets(socketOwnershipProcessView_);
    }
    if (calibrating_) {
        baseline_.listeners.insert(current.listeners.begin(), current.listeners.end());
        baseline_.remotes.insert(current.remotes.begin(), current.remotes.end());
    } else {
        std::set<std::string> active;
        for (const auto& listener : current.listeners) {
            if (listener.rfind("tcp", 0) != 0) continue;
            if (baseline_.listeners.find(listener) == baseline_.listeners.end()) {
                const std::string key = "listener:" + listener;
                active.insert(key);
                const NetworkSocket* record = findNetworkRecord(current, listener);
                auto context = networkContext(record, processes_);
                context.attributes.emplace("listener", listener);
                setFinding(key, Severity::Medium, "network",
                           "New listening socket outside baseline: " + listener +
                               ownerSuffix(record),
                           true, std::move(context));
            }
        }
        for (auto& [key, finding] : findings_) {
            if (finding.active && key.rfind("listener:", 0) == 0 &&
                active.find(key) == active.end()) {
                setFinding(key, finding.severity, finding.category, finding.message, false);
            }
        }

        int newRemoteCount = 0;
        int detailed = 0;
        for (const auto& remote : current.remotes) {
            if (sockets_.remotes.find(remote) != sockets_.remotes.end()) continue;
            ++newRemoteCount;
            if (detailed < 10) {
                const NetworkSocket* record = findNetworkRecord(current, remote);
                addObservation(Severity::Info, "network",
                               "New established endpoint: " + remote + ownerSuffix(record),
                               networkContext(record, processes_));
                ++detailed;
            }
        }
        if (newRemoteCount > 10) {
            addObservation(Severity::Low, "network",
                           "Burst of " + std::to_string(newRemoteCount) +
                               " new established network endpoints (first 10 detailed)",
                           {{}, {}, {}, {{"new_endpoint_count", std::to_string(newRemoteCount)},
                                         {"detailed_count", "10"},
                                         {"burst", "true"}}});
        }
    }
    sockets_ = std::move(current);
}

void RescueApp::scanStableSocketObjectContinuityState() {
    const SocketDiagCookieSnapshot diag = observeSocketDiagCookies();
    const StableSocketObjectSnapshot current =
        buildStableSocketObjectContinuity(sockets_, diag);
    const auto currentTupleCookies = boundSocketCookiesByTuple(current);
    const auto currentCookieTuples = boundSocketTupleByCookie(current);

    if (!calibrating_ && stableSocketObjectStateInitialized_) {


        const auto transitions = detectStableSocketObjectTransitions(
            stableSocketTupleCookies_, stableSocketCookieTuples_,
            currentTupleCookies, currentCookieTuples);
        for (const auto& transition : transitions) {
            ObservationContext context;
            context.attributes.emplace("socket_object_schema",
                std::to_string(kStableSocketObjectContinuitySchemaVersion));
            context.attributes.emplace("socket_object_model", kStableSocketObjectContinuityModel);
            context.attributes.emplace("invariant", kStableSocketObjectInvariant);
            context.attributes.emplace("invariant_version",
                std::to_string(kStableSocketObjectInvariantVersion));
            context.attributes.emplace("socket_object_transition",
                socketObjectTransitionName(transition.transition));
            context.attributes.emplace("object_witness", "linux-netlink-sock-diag-cookie");
            context.attributes.emplace("network_activity_causal_attribution", "not_claimed");

            if (transition.transition == SocketObjectTransition::TupleRebound) {
                context.attributes.emplace("tuple_key", transition.tupleKey);
                context.attributes.emplace("previous_object_count",
                    std::to_string(transition.previousObjectCount));
                context.attributes.emplace("current_object_count",
                    std::to_string(transition.currentObjectCount));
                context.attributes.emplace("tuple_continuity_interpretation",
                    "same_tuple_not_same_socket_object");
                addObservation(Severity::Info, "socket-object-continuity",
                    "Stable Socket Object Continuity observed the same endpoint tuple with a disjoint kernel socket-cookie set",
                    std::move(context));
                ++stableSocketTupleRebindings_;
            } else if (transition.transition == SocketObjectTransition::ObjectTupleChanged) {
                context.attributes.emplace("socket_cookie", socketCookieHex(transition.socketCookie));
                context.attributes.emplace("previous_tuple_key", transition.previousTupleKey);
                context.attributes.emplace("current_tuple_key", transition.currentTupleKey);
                context.attributes.emplace("object_continuity_interpretation",
                    "same_kernel_socket_object_observed_across_tuple_change");
                addObservation(Severity::Info, "socket-object-continuity",
                    "Stable Socket Object Continuity retained one kernel socket object across an endpoint-tuple change",
                    std::move(context));
                ++stableSocketObjectTupleChanges_;
            }
            ++stableSocketObjectTransitions_;
        }
    }

    stableSocketObjects_ = current;
    stableSocketTupleCookies_ = currentTupleCookies;
    stableSocketCookieTuples_ = currentCookieTuples;
    stableSocketObjectStateInitialized_ = true;
}

void RescueApp::emitStableSocketObjectCheckpoint() {
    ObservationContext context;
    context.attributes.emplace("socket_object_schema",
        std::to_string(kStableSocketObjectContinuitySchemaVersion));
    context.attributes.emplace("socket_object_model", kStableSocketObjectContinuityModel);
    context.attributes.emplace("invariant", kStableSocketObjectInvariant);
    context.attributes.emplace("invariant_version",
        std::to_string(kStableSocketObjectInvariantVersion));
    context.attributes.emplace("socket_object_checkpoint", "true");
    context.attributes.emplace("backend_available",
        stableSocketObjects_.backendAvailable ? "true" : "false");
    context.attributes.emplace("coverage_complete",
        stableSocketObjects_.coverageComplete ? "true" : "false");
    context.attributes.emplace("sockets_considered",
        std::to_string(stableSocketObjects_.socketsConsidered));
    context.attributes.emplace("relations_evaluated",
        std::to_string(stableSocketObjects_.relationsEvaluated));
    context.attributes.emplace("object_bound", std::to_string(stableSocketObjects_.bound));
    context.attributes.emplace("object_unavailable", std::to_string(stableSocketObjects_.unavailable));
    context.attributes.emplace("object_indeterminate", std::to_string(stableSocketObjects_.indeterminate));
    context.attributes.emplace("cookie_collisions", std::to_string(stableSocketObjects_.cookieCollisions));
    context.attributes.emplace("diag_queries_attempted",
        std::to_string(stableSocketObjects_.diagQueriesAttempted));
    context.attributes.emplace("diag_queries_succeeded",
        std::to_string(stableSocketObjects_.diagQueriesSucceeded));
    context.attributes.emplace("diag_records_observed",
        std::to_string(stableSocketObjects_.diagRecordsObserved));
    context.attributes.emplace("diag_bounded_omitted",
        std::to_string(stableSocketObjects_.diagBoundedOmitted));
    context.attributes.emplace("bounded_omitted",
        std::to_string(stableSocketObjects_.boundedOmitted));
    context.attributes.emplace("transition_records",
        std::to_string(stableSocketObjectTransitions_));
    context.attributes.emplace("tuple_rebindings",
        std::to_string(stableSocketTupleRebindings_));
    context.attributes.emplace("object_tuple_changes",
        std::to_string(stableSocketObjectTupleChanges_));
    context.attributes.emplace("object_witness", "linux-netlink-sock-diag-cookie");
    context.attributes.emplace("object_identity_scope",
        "current-network-namespace-observed-socket-lifetime");
    context.attributes.emplace("tuple_continuity_interpretation",
        "same_tuple_not_same_socket_object");
    context.attributes.emplace("network_activity_causal_attribution", "not_claimed");
    if (!stableSocketObjects_.failureReasons.empty()) {
        context.attributes.emplace("coverage_reason", stableSocketObjects_.failureReasons.front());
    }
    addObservation(stableSocketObjects_.coverageComplete ? Severity::Info : Severity::Low,
        "socket-object-continuity",
        "Stable Socket Object Continuity checkpoint: evaluated " +
            std::to_string(stableSocketObjects_.relationsEvaluated) +
            " current sockets; kernel-cookie-bound=" +
            std::to_string(stableSocketObjects_.bound) +
            "; unavailable=" + std::to_string(stableSocketObjects_.unavailable) +
            "; indeterminate=" + std::to_string(stableSocketObjects_.indeterminate),
        std::move(context));
}

void RescueApp::scanProcessSocketOwnershipState() {
    const ProcessSocketOwnershipSnapshot current =
        buildProcessSocketOwnershipContinuity(sockets_, socketOwnershipProcessView_);
    std::map<std::string, std::string> currentSignatures;
    std::map<std::string, std::string> currentOwnerSets;
    std::map<std::string, SocketOwnershipState> currentStates;

    const auto addRelationAttributes = [](ObservationContext& context,
                                          const SocketOwnershipRelation& relation) {
        context.attributes.emplace("ownership_schema",
            std::to_string(kProcessSocketOwnershipContinuitySchemaVersion));
        context.attributes.emplace("ownership_model", kProcessSocketOwnershipContinuityModel);
        context.attributes.emplace("invariant", kExactSocketOwnerInvariant);
        context.attributes.emplace("invariant_version",
            std::to_string(kExactSocketOwnerInvariantVersion));
        context.attributes.emplace("ownership_state", socketOwnershipStateName(relation.state));
        context.attributes.emplace("protocol", relation.protocol);
        context.attributes.emplace("local_endpoint", relation.localEndpoint);
        context.attributes.emplace("remote_endpoint", relation.remoteEndpoint);
        context.attributes.emplace("socket_state", relation.stateLabel);
        context.attributes.emplace("socket_inode", std::to_string(relation.inode));
        context.attributes.emplace("socket_uid", std::to_string(relation.socketUid));
        context.attributes.emplace("owner_count", std::to_string(relation.owners.size()));
        context.attributes.emplace("socket_witness", relation.socketWitness);
        context.attributes.emplace("ownership_witness", relation.ownershipWitness);
        context.attributes.emplace("ownership_interpretation", relation.interpretation);
        context.attributes.emplace("network_activity_causal_attribution", "not_claimed");
        context.attributes.emplace("conntrack_socket_binding",
            "endpoint_correlation_only_not_socket_identity");
        context.attributes.emplace("ownership_reason", relation.reason);
        if (relation.owners.size() == 1U) {
            const auto& owner = relation.owners.front();
            context.pid = owner.pid;
            context.attributes.emplace("start_time_ticks",
                                       std::to_string(owner.startTimeTicks));
            if (!owner.processName.empty()) {
                context.attributes.emplace("process_name", owner.processName);
            }
            if (!owner.executable.empty()) {
                context.attributes.emplace("executable", owner.executable);
            }
            if (!owner.netNamespace.empty()) {
                context.attributes.emplace("network_namespace", owner.netNamespace);
            }
        } else if (!relation.owners.empty()) {
            std::string identities;
            for (const auto& owner : relation.owners) {
                if (!identities.empty()) identities += ',';
                identities += std::to_string(owner.pid) + ':' +
                              std::to_string(owner.startTimeTicks);
            }
            context.attributes.emplace("owner_identities", identities);
        }
    };

    for (const auto& [key, relation] : current.relations) {
        const std::string signature = socketOwnershipRelationSignature(relation);
        const std::string ownerSet = socketOwnershipOwnerSetSignature(relation);
        currentSignatures.emplace(key, signature);
        currentOwnerSets.emplace(key, ownerSet);
        currentStates.emplace(key, relation.state);

        if (calibrating_) continue;
        const auto previousSignature = socketOwnershipSignatures_.find(key);
        const auto previousOwnerSet = socketOwnershipOwnerSets_.find(key);
        const auto previousState = socketOwnershipStates_.find(key);
        if (previousSignature == socketOwnershipSignatures_.end() ||
            previousState == socketOwnershipStates_.end()) {
            continue;
        }
        if (previousSignature->second == signature) continue;
        const bool ownerSetChanged = previousOwnerSet == socketOwnershipOwnerSets_.end() ||
            previousOwnerSet->second != ownerSet;
        const SocketOwnershipTransition transition = classifySocketOwnershipTransition(
            previousState->second, relation.state, ownerSetChanged);
        if (transition == SocketOwnershipTransition::None) continue;

        ObservationContext context;
        addRelationAttributes(context, relation);
        context.attributes.emplace("ownership_transition",
                                   socketOwnershipTransitionName(transition));
        context.attributes.emplace("previous_ownership_state",
                                   socketOwnershipStateName(previousState->second));
        context.attributes.emplace("owner_set_changed", ownerSetChanged ? "true" : "false");
        const bool positive = transition == SocketOwnershipTransition::EnteredIdentityConflict ||
            transition == SocketOwnershipTransition::IdentityConflictChanged;
        const Severity severity = positive ? Severity::Medium
            : (transition == SocketOwnershipTransition::IdentityConflictResolved
                   ? Severity::Info : Severity::Low);
        addObservation(severity, "socket-ownership",
            "Process / Socket Ownership Continuity " +
                std::string(socketOwnershipTransitionName(transition)) + " for " +
                relation.protocol + " inode " + std::to_string(relation.inode) +
                ": " + relation.reason,
            std::move(context));
        ++socketOwnershipTransitions_;
        if (positive) ++socketOwnershipPositiveTransitions_;
    }

    if (!calibrating_) {
        for (const auto& [key, previousState] : socketOwnershipStates_) {
            if (!socketOwnershipStateIsPositive(previousState) ||
                currentStates.find(key) != currentStates.end()) continue;
            const auto previousRelation = socketOwnership_.relations.find(key);
            if (previousRelation == socketOwnership_.relations.end()) continue;
            ObservationContext context;
            addRelationAttributes(context, previousRelation->second);
            context.attributes.emplace("ownership_transition", "relation-ended");
            context.attributes.emplace("previous_ownership_state",
                                       socketOwnershipStateName(previousState));
            context.attributes.emplace("relation_disposition",
                                       "ended_without_observed_coherent_resolution");
            addObservation(Severity::Info, "socket-ownership",
                "Process / Socket Ownership Continuity conflict relation ended for " +
                    previousRelation->second.protocol + " inode " +
                    std::to_string(previousRelation->second.inode) +
                    "; this is not counted as an observed coherent resolution",
                std::move(context));
            ++socketOwnershipTransitions_;
        }
    }

    socketOwnership_ = current;
    socketOwnershipSignatures_ = std::move(currentSignatures);
    socketOwnershipOwnerSets_ = std::move(currentOwnerSets);
    socketOwnershipStates_ = std::move(currentStates);
}

void RescueApp::emitProcessSocketOwnershipCheckpoint() {
    ObservationContext context;
    context.attributes.emplace("ownership_schema",
        std::to_string(kProcessSocketOwnershipContinuitySchemaVersion));
    context.attributes.emplace("ownership_model", kProcessSocketOwnershipContinuityModel);
    context.attributes.emplace("invariant", kExactSocketOwnerInvariant);
    context.attributes.emplace("invariant_version",
        std::to_string(kExactSocketOwnerInvariantVersion));
    context.attributes.emplace("ownership_checkpoint", "true");
    context.attributes.emplace("sockets_considered",
        std::to_string(socketOwnership_.socketsConsidered));
    context.attributes.emplace("relations_evaluated",
        std::to_string(socketOwnership_.relationsEvaluated));
    context.attributes.emplace("coherent", std::to_string(socketOwnership_.coherent));
    context.attributes.emplace("unattributed", std::to_string(socketOwnership_.unattributed));
    context.attributes.emplace("identity_conflict",
        std::to_string(socketOwnership_.identityConflict));
    context.attributes.emplace("indeterminate", std::to_string(socketOwnership_.indeterminate));
    context.attributes.emplace("shared_ownership",
        std::to_string(socketOwnership_.sharedOwnership));
    context.attributes.emplace("owner_identities",
        std::to_string(socketOwnership_.ownerIdentities));
    context.attributes.emplace("nodes", std::to_string(socketOwnership_.nodeCount));
    context.attributes.emplace("edges", std::to_string(socketOwnership_.edgeCount));
    context.attributes.emplace("bounded_omitted",
        std::to_string(socketOwnership_.boundedOmitted));
    context.attributes.emplace("transition_records",
        std::to_string(socketOwnershipTransitions_));
    context.attributes.emplace("positive_transition_records",
        std::to_string(socketOwnershipPositiveTransitions_));
    context.attributes.emplace("socket_witness", "collector-/proc/net-socket-table");
    context.attributes.emplace("ownership_witness", "collector-stable-/proc/<pid>/fd+stat");
    context.attributes.emplace("procfs_witness_relationship",
                               "same-kernel-view_temporally-stability-checked");
    context.attributes.emplace("conntrack_socket_binding",
                               "endpoint_correlation_only_not_socket_identity");
    context.attributes.emplace("network_activity_causal_attribution", "not_claimed");
    context.attributes.emplace("ownership_interpretation",
                               "ownership_evidence_not_network_causality");
    addObservation(socketOwnership_.identityConflict > 0U ? Severity::Low : Severity::Info,
        "socket-ownership",
        "Process / Socket Ownership Continuity checkpoint: evaluated " +
            std::to_string(socketOwnership_.relationsEvaluated) +
            " observed socket relations; exact coherent=" +
            std::to_string(socketOwnership_.coherent) +
            "; unattributed=" + std::to_string(socketOwnership_.unattributed) +
            "; identity-conflict=" + std::to_string(socketOwnership_.identityConflict) +
            "; indeterminate=" + std::to_string(socketOwnership_.indeterminate),
        std::move(context));
}

void RescueApp::scanIntegrityState() {
    auto currentModules = collectorSnapshot_ ? collectorSnapshot_->modules : scanModules();
    auto currentMounts = collectorSnapshot_ ? collectorSnapshot_->mounts : scanMounts();
    auto currentHashes = collectorSnapshot_ ? collectorSnapshot_->criticalHashes : scanCriticalFiles();
    auto currentSysctls = collectorSnapshot_ ? collectorSnapshot_->sysctls : scanSysctls();
    auto currentPersistence = collectorSnapshot_ ? collectorSnapshot_->persistence : scanPersistence();
    const int currentTaint = collectorSnapshot_ ? collectorSnapshot_->kernelTaint : readKernelTaint();

    if (!persistenceBaselineInitialized_) {
        persistenceBaseline_ = currentPersistence.entries;
        packageBaseline_ = currentPersistence.packageIntegrity;
        persistenceBaselineInitialized_ = true;
        const PackageIntegrityCounts packageCounts =
            countPackageIntegrityStates(currentPersistence.packageIntegrity);
        addObservation(persistentBaselineActive_ ? Severity::Low : Severity::Info,
                       "persistence",
                       persistentBaselineActive_
                           ? "Initialized a runtime persistence inventory; legacy baseline schema v1 has no signed persistence policy"
                           : "Initialized persistence and package-integrity inventory",
                       {{}, {}, {}, {{"entry_count", std::to_string(persistenceBaseline_.size())},
                                     {"package_policy_count", std::to_string(packageBaseline_.size())},
                                     {"package_backend", currentPersistence.packageBackend},
                                     {"package_verified", std::to_string(packageCounts.verified)},
                                     {"package_mismatches", std::to_string(packageCounts.mismatches)},
                                     {"package_missing", std::to_string(packageCounts.missing)},
                                     {"package_owned_unverified", std::to_string(packageCounts.ownedUnverified)},
                                     {"package_unowned", std::to_string(packageCounts.unowned)},
                                     {"runtime_only", persistentBaselineActive_ ? "true" : "false"},
                                     {"baseline_schema", baselineStatus_.metadata
                                         ? std::to_string(baselineStatus_.metadata->schemaVersion) : "ephemeral"}}});
    }

    if (calibrating_) {
        baseline_.modules.insert(currentModules.begin(), currentModules.end());
        baseline_.mounts.insert(currentMounts.begin(), currentMounts.end());
        baseline_.criticalHashes = currentHashes;
        baseline_.sysctls = currentSysctls;
        baseline_.kernelTaint = currentTaint;
    } else {
        std::set<std::string> activeModules;
        for (const auto& module : currentModules) {
            if (baseline_.modules.find(module) == baseline_.modules.end()) {
                const std::string key = "module:" + module;
                activeModules.insert(key);
                setFinding(key, Severity::Medium, "kernel",
                           "Kernel module loaded outside baseline: " + module, true,
                           {{}, {}, {}, {{"module", module}}});
            }
        }
        closeMissingFindings("module:", activeModules);

        std::set<std::string> activeMounts;
        for (const auto& mount : currentMounts) {
            if (baseline_.mounts.find(mount) == baseline_.mounts.end()) {
                const std::string key = "mount:" + mount;
                activeMounts.insert(key);
                setFinding(key, Severity::Low, "mount",
                           "New mount outside baseline: " + mount, true,
                           {{}, {}, {}, {{"mount", mount}}});
            }
        }
        closeMissingFindings("mount:", activeMounts);

        std::set<std::string> activeFiles;
        std::set<std::string> indeterminateFileFingerprints;
        for (const auto& [path, fingerprint] : currentHashes) {
            if (fileFingerprintUnstable(fingerprint)) {
                const std::string key = "file-fingerprint-indeterminate:" + path;
                indeterminateFileFingerprints.insert(key);
                setFinding(key, Severity::Low, "integrity",
                           "Critical file fingerprint was unstable during descriptor-bound inspection: " + path,
                           true, {{}, {}, {}, {{"path", path},
                                                {"current_fingerprint", fingerprint},
                                                {"integrity_drift_claim", "suspended"},
                                                {"reason", "file or symlink object/metadata could not be bound stably during descriptor-bound fingerprinting"}}});
                continue;
            }
            const auto baseline = baseline_.criticalHashes.find(path);
            if (baseline != baseline_.criticalHashes.end() && baseline->second != fingerprint) {
                const std::string key = "file:" + path;
                activeFiles.insert(key);
                const Severity severity =
                    (path == "/etc/ld.so.preload" || path == "/etc/passwd" ||
                     path == "/etc/shadow" || path == "/usr/bin/sudo")
                        ? Severity::High
                        : Severity::Medium;
                setFinding(key, severity, "integrity",
                           "Critical file changed since baseline: " + path, true,
                           {{}, {}, {}, {{"path", path},
                                         {"baseline_fingerprint", baseline->second},
                                         {"current_fingerprint", fingerprint}}});
            }
        }
        closeMissingFindings("file:", activeFiles);
        closeMissingFindings("file-fingerprint-indeterminate:", indeterminateFileFingerprints);

        std::set<std::string> activeSysctls;
        for (const auto& [name, value] : currentSysctls) {
            const auto baseline = baseline_.sysctls.find(name);
            if (baseline != baseline_.sysctls.end() && baseline->second != value) {
                const std::string key = "sysctl:" + name;
                activeSysctls.insert(key);
                setFinding(key, Severity::Medium, "kernel",
                           "Security-related sysctl changed: " + name + " (" +
                               baseline->second + " -> " + value + ")",
                           true,
                           {{}, {}, {}, {{"sysctl", name},
                                         {"baseline_value", baseline->second},
                                         {"current_value", value}}});
            }
        }
        closeMissingFindings("sysctl:", activeSysctls);

        const bool taintChanged = baseline_.kernelTaint >= 0 && currentTaint >= 0 &&
                                  currentTaint != baseline_.kernelTaint;
        setFinding("kernel-taint", Severity::Medium, "kernel",
                   "Kernel taint value changed from " + std::to_string(baseline_.kernelTaint) +
                       " to " + std::to_string(currentTaint),
                   taintChanged,
                   {{}, {}, {}, {{"baseline_taint", std::to_string(baseline_.kernelTaint)},
                                     {"current_taint", std::to_string(currentTaint)}}});
    }

    if (!calibrating_ && persistenceBaselineInitialized_) {
        std::set<std::string> activePersistence;
        std::map<std::string, PersistenceChangeAssessment> activeContentEquivalent;
        for (const auto& [key, fingerprint] : currentPersistence.entries) {
            const auto baseline = persistenceBaseline_.find(key);
            if (baseline != persistenceBaseline_.end() && baseline->second == fingerprint) continue;
            const std::string findingKey = "persistence:" + key;
            const auto separator = key.find('|');
            const std::string category = separator == std::string::npos ? "persistence" : key.substr(0, separator);
            const std::string path = separator == std::string::npos ? key : key.substr(separator + 1U);

            PersistenceChangeAssessment assessment;
            if (baseline != persistenceBaseline_.end()) {
                const PersistencePolicyDecision decision =
                    decidePersistencePolicy(baseline->second, fingerprint);
                assessment = decision.assessment;
                if (!decision.createFinding && decision.emitInformationalObservation) {
                    activeContentEquivalent.emplace(key, assessment);
                    if (contentEquivalentPersistence_.find(key) == contentEquivalentPersistence_.end()) {
                        addObservation(Severity::Info, "persistence",
                                       "Content-equivalent persistence rewrite: " + path +
                                           " [" + category + "]",
                                       {{}, {}, {}, {{"path", path},
                                                     {"persistence_category", category},
                                                     {"action", "content-equivalent-rewrite"},
                                                     {"persistence_change_classification",
                                                      persistenceChangeClassName(assessment.classification)},
                                                     {"changed_fields",
                                                      persistenceChangedFieldsText(assessment)},
                                                     {"comparison_complete", "true"},
                                                     {"score_penalty", "false"},
                                                     {"writer_identity_trusted", "false"},
                                                     {"baseline_fingerprint", baseline->second},
                                                     {"current_fingerprint", fingerprint}}});
                    }
                    continue;
                }
            }

            activePersistence.insert(findingKey);
            Severity severity = Severity::Medium;
            if (category == "dynamic-loader" || category == "pam" ||
                category == "authorized-keys" || category == "privileged-executable") {
                severity = Severity::High;
            }
            const std::string action = baseline == persistenceBaseline_.end() ? "appeared" : "changed";
            ObservationContext context{{}, {}, {}, {{"path", path},
                                                    {"persistence_category", category},
                                                    {"action", action},
                                                    {"baseline_fingerprint", baseline == persistenceBaseline_.end()
                                                        ? "absent" : baseline->second},
                                                    {"current_fingerprint", fingerprint}}};
            if (baseline != persistenceBaseline_.end()) {
                context.attributes.emplace("persistence_change_classification",
                                           persistenceChangeClassName(assessment.classification));
                context.attributes.emplace("changed_fields",
                                           persistenceChangedFieldsText(assessment));
                context.attributes.emplace("comparison_complete",
                    assessment.classification == PersistenceChangeClass::IncompleteComparison
                        ? "false" : "true");
                context.attributes.emplace("comparison_reason", assessment.reason);
            } else {
                context.attributes.emplace("persistence_change_classification", "appeared");
                context.attributes.emplace("comparison_complete", "false");
            }
            setFinding(findingKey, severity, "persistence",
                       "Persistence-sensitive entry " + action + ": " + path +
                           " [" + category + "]",
                       true, std::move(context));
        }
        for (const auto& [key, fingerprint] : persistenceBaseline_) {
            if (currentPersistence.entries.find(key) != currentPersistence.entries.end()) continue;
            const std::string findingKey = "persistence:" + key;
            activePersistence.insert(findingKey);
            const auto separator = key.find('|');
            const std::string category = separator == std::string::npos ? "persistence" : key.substr(0, separator);
            const std::string path = separator == std::string::npos ? key : key.substr(separator + 1U);
            setFinding(findingKey, Severity::Medium, "persistence",
                       "Persistence-sensitive entry disappeared: " + path + " [" + category + "]",
                       true,
                       {{}, {}, {}, {{"path", path}, {"persistence_category", category},
                                     {"action", "removed"},
                                     {"baseline_fingerprint", fingerprint},
                                     {"current_fingerprint", "absent"}}});
        }
        closeMissingFindings("persistence:", activePersistence);
        contentEquivalentPersistence_ = std::move(activeContentEquivalent);

        std::set<std::string> activePackageIntegrity;
        std::set<std::string> activePackagePolicy;

        // Checksum failures are intrinsic facts. A signed baseline must never suppress
        // a current mismatch or missing checksum-tracked file, even if an operator
        // accidentally approved that state in the past.
        for (const auto& [key, stateValue] : currentPersistence.packageIntegrity) {
            const PackageIntegrityState state = packageIntegrityStateFromValue(stateValue);
            if (!packageIntegrityStateIsFailure(state)) continue;
            const std::string findingKey = "package-integrity:" + key;
            activePackageIntegrity.insert(findingKey);
            const auto separator = key.find('|');
            const std::string path = separator == std::string::npos ? key : key.substr(separator + 1U);
            const bool mismatch = state == PackageIntegrityState::Mismatch;
            setFinding(findingKey, Severity::High, "package-integrity",
                       mismatch ? "Package checksum mismatch: " + path
                                : "Checksum-tracked package file is missing or unreadable: " + path,
                       true,
                       {{}, {}, {}, {{"path", path},
                                     {"package_state", stateValue},
                                     {"package_classification", packageIntegrityStateName(state)},
                                     {"integrity_failure", "true"},
                                     {"backend", currentPersistence.packageBackend},
                                     {"signed_policy", signedPersistencePolicy_ ? "true" : "false"}}});
        }
        closeMissingFindings("package-integrity:", activePackageIntegrity);

        // Signed policy drift is separate from checksum verification. Coverage-only
        // states remain useful inventory, but do not become integrity failures.
        if (signedPersistencePolicy_) {
            for (const auto& [key, approvedState] : packageBaseline_) {
                const auto current = currentPersistence.packageIntegrity.find(key);
                if (current != currentPersistence.packageIntegrity.end() &&
                    current->second == approvedState) continue;
                const std::string findingKey = "package-policy:" + key;
                activePackagePolicy.insert(findingKey);
                const auto separator = key.find('|');
                const std::string path = separator == std::string::npos ? key : key.substr(separator + 1U);
                const std::string currentState = current == currentPersistence.packageIntegrity.end()
                    ? "absent-from-current-package-scan" : current->second;
                const PackageIntegrityState classification =
                    packageIntegrityStateFromValue(currentState);
                const Severity severity = packageIntegrityStateIsFailure(classification)
                    ? Severity::High : Severity::Medium;
                setFinding(findingKey, severity, "package-policy",
                           "Package policy differs from the signed baseline: " + path, true,
                           {{}, {}, {}, {{"path", path},
                                         {"approved_package_state", approvedState},
                                         {"current_package_state", currentState},
                                         {"package_classification", packageIntegrityStateName(classification)},
                                         {"integrity_failure", packageIntegrityStateIsFailure(classification)
                                             ? "true" : "false"},
                                         {"policy_drift", "true"},
                                         {"backend", currentPersistence.packageBackend},
                                         {"signed_policy", "true"}}});
            }

            for (const auto& [key, currentState] : currentPersistence.packageIntegrity) {
                if (packageBaseline_.find(key) != packageBaseline_.end()) continue;
                const std::string findingKey = "package-policy:" + key;
                activePackagePolicy.insert(findingKey);
                const auto separator = key.find('|');
                const std::string path = separator == std::string::npos ? key : key.substr(separator + 1U);
                const PackageIntegrityState classification =
                    packageIntegrityStateFromValue(currentState);
                const Severity severity = packageIntegrityStateIsFailure(classification)
                    ? Severity::High : Severity::Medium;
                setFinding(findingKey, severity, "package-policy",
                           "Package persistence entry is not approved by the signed baseline: " + path,
                           true,
                           {{}, {}, {}, {{"path", path},
                                         {"approved_package_state", "absent"},
                                         {"current_package_state", currentState},
                                         {"package_classification", packageIntegrityStateName(classification)},
                                         {"integrity_failure", packageIntegrityStateIsFailure(classification)
                                             ? "true" : "false"},
                                         {"policy_drift", "true"},
                                         {"backend", currentPersistence.packageBackend},
                                         {"signed_policy", "true"}}});
            }
        }
        closeMissingFindings("package-policy:", activePackagePolicy);

        const PackageIntegrityCounts packageCounts =
            countPackageIntegrityStates(currentPersistence.packageIntegrity);
        setFinding("package-coverage:unknown-state", Severity::Low, "package-coverage",
                   "Package inventory contains unrecognized state encodings; coverage is incomplete",
                   packageCounts.unknown > 0U,
                   {{}, {}, {}, {{"unknown_states", std::to_string(packageCounts.unknown)},
                                 {"backend", currentPersistence.packageBackend}}});
        setFinding("package-coverage:backend-unavailable", Severity::Low, "package-coverage",
                   "Package metadata backend is unavailable; persistence files could not be classified",
                   currentPersistence.packageBackend == "unavailable",
                   {{}, {}, {}, {{"backend", currentPersistence.packageBackend}}});

        setFinding("persistence-truncated", Severity::Low, "persistence",
                   "Persistence inventory reached its configured bound; some entries were not recorded",
                   currentPersistence.truncatedEntries > 0U,
                   {{}, {}, {}, {{"truncated_entries", std::to_string(currentPersistence.truncatedEntries)},
                                 {"recorded_entries", std::to_string(currentPersistence.entries.size())}}});
    }

    modules_ = std::move(currentModules);
    mounts_ = std::move(currentMounts);
    criticalHashes_ = std::move(currentHashes);
    sysctls_ = std::move(currentSysctls);
    persistence_ = std::move(currentPersistence);
}

void RescueApp::closeMissingFindings(const std::string& prefix,
                                     const std::set<std::string>& active) {
    for (auto& [key, finding] : findings_) {
        if (finding.active && key.rfind(prefix, 0) == 0 && active.find(key) == active.end()) {
            setFinding(key, finding.severity, finding.category, finding.message, false);
        }
    }
}

void RescueApp::scanProcessViewMismatch() {
    if (!processEventHealth_.available || !processEventHealth_.subscribed ||
        !processReconciler_.seeded()) {
        setFinding("process-reconciliation", Severity::Low, "process-reconciliation",
                   "Independent CN_PROC process view is unavailable; /proc snapshots remain active",
                   false,
                   {{}, {}, {}, {{"secondary_view", "cn_proc"},
                                  {"available", "false"}}});
        lastProcessReconciliation_ = {};
        return;
    }

    const bool eventStreamHealthy = processEventHealth_.droppedEvents == 0U &&
        processEventCursorLost_ == 0U;
    lastProcessReconciliation_ = processReconciler_.reconcile(
        processes_, eventStreamHealthy, enhancedVisibility());

    for (const auto& issue : lastProcessReconciliation_.issues) {
        if (issue.active) continue;
        ObservationContext context = processContext(issue.process);
        context.attributes.emplace("reconciliation_kind", issue.kind);
        context.attributes.emplace("reason", issue.reason);
        context.attributes.emplace("consecutive_scans",
                                   std::to_string(issue.consecutiveScans));
        addObservation(Severity::Info, "collector",
                       "Process reconciliation: " + reconciliationProcessLabel(issue.process) +
                           " — " + issue.reason,
                       std::move(context));
    }

    if (lastProcessReconciliation_.activeIssueCount == 0U) {
        setFinding("process-reconciliation", Severity::Low, "process-reconciliation",
                   "Process event/snapshot reconciliation is consistent", false,
                   {{}, {}, {}, {{"secondary_view", "cn_proc"},
                                  {"active_issues", "0"}}});
        return;
    }

    ObservationContext context;
    for (const auto& issue : lastProcessReconciliation_.issues) {
        if (!issue.active) continue;
        context = processContext(issue.process);
        context.attributes.emplace("reconciliation_kind", issue.kind);
        context.attributes.emplace("reason", issue.reason);
        context.attributes.emplace("consecutive_scans",
                                   std::to_string(issue.consecutiveScans));
        break;
    }
    context.attributes.emplace("secondary_view", "cn_proc");
    context.attributes.emplace("active_issues",
                               std::to_string(lastProcessReconciliation_.activeIssueCount));
    context.attributes.emplace("event_stream_healthy", eventStreamHealthy ? "true" : "false");
    context.attributes.emplace("thread_lifecycle_events_ignored",
        std::to_string(processReconciler_.stats().threadLifecycleEventsIgnored));
    setFinding("process-reconciliation", lastProcessReconciliation_.highestActiveSeverity,
               "process-reconciliation", reconciliationSummary(lastProcessReconciliation_), true,
               std::move(context));
}

void RescueApp::pollFilesystemEvents(Clock::time_point now) {
    const InotifyWatchHealth before = watcher_.health();
    for (const auto& change : watcher_.poll()) {
        if ((change.mask & IN_Q_OVERFLOW) != 0U) continue;
        if (calibrating_) continue;

        std::string action = "changed";
        if ((change.mask & (IN_CREATE | IN_MOVED_TO)) != 0U) action = "created";
        else if ((change.mask & (IN_DELETE | IN_MOVED_FROM)) != 0U) action = "removed";
        else if ((change.mask & IN_CLOSE_WRITE) != 0U) action = "written";
        else if ((change.mask & IN_ATTRIB) != 0U) action = "metadata changed";
        else if ((change.mask & (IN_DELETE_SELF | IN_MOVE_SELF)) != 0U) action = "watch root replaced";

        Severity severity = Severity::Info;
        if (change.path.rfind("/etc/", 0) == 0 ||
            change.path.rfind("/var/spool/cron", 0) == 0 ||
            change.path.find("/.ssh/") != std::string::npos ||
            change.path.find("/.config/systemd/") != std::string::npos ||
            change.path.find("/.config/autostart/") != std::string::npos) {
            severity = Severity::Low;
        }
        const bool isDirectoryEvent = (change.mask & IN_ISDIR) != 0U;
        if (!isDirectoryEvent &&
            (change.path.rfind("/tmp/", 0) == 0 ||
             change.path.rfind("/var/tmp/", 0) == 0 ||
             change.path.rfind("/dev/shm/", 0) == 0)) {
            struct stat status{};
            if (::stat(change.path.c_str(), &status) == 0 && S_ISREG(status.st_mode) &&
                (status.st_mode & 0111) != 0) {
                severity = Severity::Medium;
            }
        }
        addObservation(severity, "filesystem", change.path + " " + action,
                       {{}, {}, {}, {{"path", change.path},
                                     {"action", action},
                                     {"object_type", isDirectoryEvent ? "directory" : "file_or_link"},
                                     {"recursive_watch", "true"},
                                     {"inotify_mask", std::to_string(change.mask)}}});
    }

    const bool periodicRebuild = now - lastPersistenceWatchRebuild_ >=
        std::chrono::seconds(options_.persistenceWatchRebuildSeconds);
    if (watcher_.rebuildRequested() || periodicRebuild) {
        const bool requested = watcher_.rebuildRequested();
        const bool rebuilt = watcher_.rebuild();
        lastPersistenceWatchRebuild_ = now;
        const InotifyWatchHealth health = watcher_.health();
        addObservation(rebuilt ? Severity::Info : Severity::Low, "filesystem",
                       std::string(requested ? "Rebuilt persistence watch tree after watch loss"
                                             : "Periodically rebuilt persistence watch tree") +
                           "; active watches=" + std::to_string(health.activeWatches),
                       {{}, {}, {}, {{"watch_count", std::to_string(health.activeWatches)},
                                     {"watch_limit", std::to_string(health.maximumWatches)},
                                     {"rebuilds", std::to_string(health.rebuilds)},
                                     {"truncated", health.truncated ? "true" : "false"}}});
    }

    const InotifyWatchHealth after = watcher_.health();
    if (after.queueOverflows > before.queueOverflows) {
        addObservation(Severity::High, "filesystem",
                       "Inotify queue overflowed; event continuity was lost and the watch tree was rebuilt",
                       {{}, {}, {}, {{"overflows", std::to_string(after.queueOverflows)},
                                     {"snapshot_reconciliation", "required"}}});
    }
    if (after.addFailures > before.addFailures) {
        addObservation(Severity::Low, "filesystem",
                       "One or more recursive persistence watches could not be installed",
                       {{}, {}, {}, {{"add_failures", std::to_string(after.addFailures)},
                                     {"watch_count", std::to_string(after.activeWatches)}}});
    }
    setFinding("persistence-watch-truncated", Severity::Medium, "filesystem",
               "Recursive persistence watch coverage reached its configured limit",
               after.truncated,
               {{}, {}, {}, {{"watch_count", std::to_string(after.activeWatches)},
                               {"watch_limit", std::to_string(after.maximumWatches)}}});
    lastWatcherHealth_ = after;
}

void RescueApp::rotateEvidenceCheckpoint(Clock::time_point now) {
    if (options_.evidenceRotateSeconds <= 0 || options_.evidenceDirectory.empty() ||
        options_.evidencePrivateKeyPath.empty() || evidenceChain_.size() == 0U) return;
    if (now - lastEvidenceRotation_ < std::chrono::seconds(options_.evidenceRotateSeconds)) return;
    lastEvidenceRotation_ = now;

    EvidenceBundleMetadata metadata;
    metadata.host = hostname_;
    metadata.rescueVersion = kVersion;
    metadata.baselineUuid = baselineStatus_.metadata ? baselineStatus_.metadata->uuid : "ephemeral";
    metadata.collectorSessionId = collectorSessionId_.empty() ? "direct" : collectorSessionId_;
    metadata.collectorStartedUnixMs = collectorStartedUnixMs_;
    metadata.collectorRestartCount = collectorRestartCount_;
    metadata.createdUnixMs = unixTimeMilliseconds();
    const std::string path = options_.evidenceDirectory + "/rescue-evidence-" +
        uniqueFileStamp() + "-segment-" + std::to_string(evidenceChain_.segmentIndex()) + ".jsonl";
    const EvidenceWriteResult result = evidenceChain_.writeBundle(
        path, metadata, options_.evidencePrivateKeyPath);
    if (!result.ok) {
        addObservation(Severity::High, "evidence",
                       "Periodic evidence checkpoint export failed: " + result.error,
                       {{}, {}, {}, {{"path", path}, {"error", result.error}}});
        return;
    }
    if (!evidenceChain_.rotateAfterCheckpoint(result)) {
        addObservation(Severity::High, "evidence",
                       "Evidence checkpoint was written but the in-memory segment could not rotate",
                       {{}, {}, {}, {{"path", path},
                                     {"checkpoint_hash", result.checkpointHash}}});
        return;
    }
    ++evidenceSegmentsWritten_;
    addObservation(Severity::Info, "evidence",
                   "Signed evidence checkpoint exported and chain rotated: " + path,
                   {{}, {}, {}, {{"path", path},
                                 {"segment_index", std::to_string(result.segmentIndex)},
                                 {"checkpoint_hash", result.checkpointHash},
                                 {"final_hash", result.finalHash},
                                 {"segments_written", std::to_string(evidenceSegmentsWritten_)}}});
}

} // namespace rescue
