#include "rescue/process_reconciliation.hpp"

#include <algorithm>
#include <limits>
#include <set>
#include <utility>

namespace rescue {
namespace {

int severityRank(Severity severity) {
    switch (severity) {
        case Severity::Info: return 0;
        case Severity::Low: return 1;
        case Severity::Medium: return 2;
        case Severity::High: return 3;
    }
    return 0;
}

} // namespace

const char* processTrackingOriginName(ProcessTrackingOrigin origin) {
    switch (origin) {
        case ProcessTrackingOrigin::InitialSnapshot: return "initial-snapshot";
        case ProcessTrackingOrigin::ForkEvent: return "fork-event";
        case ProcessTrackingOrigin::ExecEvent: return "exec-event";
        case ProcessTrackingOrigin::SnapshotReconciled: return "snapshot-reconciled";
    }
    return "unknown";
}

ProcessReconciler::ProcessReconciler(unsigned int escalationScans,
                                     unsigned int stalePruneScans,
                                     std::size_t maximumDetails)
    : escalationScans_(std::max(2U, escalationScans)),
      stalePruneScans_(std::max(1U, stalePruneScans)),
      maximumDetails_(std::max<std::size_t>(1U, maximumDetails)) {}

void ProcessReconciler::reset() {
    tracked_.clear();
    snapshotOnlyCounts_.clear();
    identityConflictCounts_.clear();
    eventOnlyCounts_.clear();
    stats_ = {};
}

void ProcessReconciler::seed(const std::map<int, ProcessInfo>& snapshot,
                             std::uint64_t subscriptionBootTicks,
                             std::uint64_t eventSequence) {
    reset();
    stats_.seeded = true;
    stats_.subscriptionBootTicks = subscriptionBootTicks;
    stats_.seedEventSequence = eventSequence;
    stats_.seedCount = snapshot.size();
    for (const auto& [pid, process] : snapshot) {
        TrackedProcessState state;
        state.process = process;
        state.process.pid = pid;
        state.origin = ProcessTrackingOrigin::InitialSnapshot;
        state.lastEventSequence = eventSequence;
        tracked_.emplace(pid, std::move(state));
    }
    stats_.trackedProcesses = tracked_.size();
}

bool ProcessReconciler::metadataReadable(const ProcessInfo& process) {
    return process.pid > 0 && process.startTimeTicks > 0U && process.uid >= 0 &&
           process.parentPid >= 0 && !process.name.empty();
}

std::string ProcessReconciler::identityKey(const ProcessInfo& process) {
    return std::to_string(process.pid) + ":" + std::to_string(process.startTimeTicks);
}

int ProcessReconciler::processIdForEvent(const ProcessEventRecord& event) {
    if (event.tgid > 0) return event.tgid;
    if (event.pid > 0) return event.pid;
    if (event.process.pid > 0) return event.process.pid;
    return -1;
}

bool ProcessReconciler::isThreadLifecycleEvent(const ProcessEventRecord& event) {
    return event.taskPid > 0 && event.taskTgid > 0 && event.taskPid != event.taskTgid;
}

void ProcessReconciler::upsertFromEvent(const ProcessEventRecord& event,
                                        ProcessTrackingOrigin origin) {
    const int pid = processIdForEvent(event);
    if (pid <= 0) return;
    ProcessInfo process = event.process;
    if (process.pid <= 0) process.pid = pid;
    if (process.parentPid < 0) process.parentPid = event.parentTgid >= 0
        ? event.parentTgid : event.parentPid;
    if (process.uid < 0) process.uid = event.uid;

    TrackedProcessState& state = tracked_[pid];
    if (process.startTimeTicks == 0U && state.process.startTimeTicks > 0U) {
        process.startTimeTicks = state.process.startTimeTicks;
    }
    if (process.name.empty()) process.name = state.process.name;
    if (process.exe.empty()) process.exe = state.process.exe;
    if (process.commandLine.empty()) process.commandLine = state.process.commandLine;
    if (process.cgroup.empty()) process.cgroup = state.process.cgroup;
    if (process.netNamespace.empty()) process.netNamespace = state.process.netNamespace;
    state.process = std::move(process);
    state.origin = origin;
    state.lastEventSequence = event.sequence;
    snapshotOnlyCounts_.erase(identityKey(state.process));
    identityConflictCounts_.erase(identityKey(state.process));
}

void ProcessReconciler::applyEvent(const ProcessEventRecord& event) {
    ++stats_.processEventsApplied;
    const bool threadLifecycle = isThreadLifecycleEvent(event);
    switch (event.kind) {
        case ProcessEventKind::Fork:
            if (threadLifecycle) {
                ++stats_.threadLifecycleEventsIgnored;
                break;
            }
            upsertFromEvent(event, ProcessTrackingOrigin::ForkEvent);
            break;
        case ProcessEventKind::Exec:
            upsertFromEvent(event, ProcessTrackingOrigin::ExecEvent);
            break;
        case ProcessEventKind::Exit: {
            if (threadLifecycle) {
                ++stats_.threadLifecycleEventsIgnored;
                break;
            }
            const int pid = processIdForEvent(event);
            if (pid > 0) {
                const auto existing = tracked_.find(pid);
                if (existing != tracked_.end()) {
                    snapshotOnlyCounts_.erase(identityKey(existing->second.process));
                    identityConflictCounts_.erase(identityKey(existing->second.process));
                    eventOnlyCounts_.erase(identityKey(existing->second.process));
                    tracked_.erase(existing);
                }
            }
            break;
        }
        case ProcessEventKind::Uid:
        case ProcessEventKind::Gid:
        case ProcessEventKind::Comm:
        case ProcessEventKind::Ptrace:
        case ProcessEventKind::Coredump:
            if (event.process.pid > 0) upsertFromEvent(event, ProcessTrackingOrigin::ExecEvent);
            break;
    }
    stats_.trackedProcesses = tracked_.size();
}

void ProcessReconciler::appendIssue(ProcessReconciliationResult& result,
                                    ProcessReconciliationIssue issue) {
    if (issue.active) {
        ++result.activeIssueCount;
        if (severityRank(issue.severity) > severityRank(result.highestActiveSeverity)) {
            result.highestActiveSeverity = issue.severity;
        }
    } else {
        ++result.informationalCount;
    }
    if (result.issues.size() < maximumDetails_) result.issues.push_back(std::move(issue));
}

ProcessReconciliationResult ProcessReconciler::reconcile(
    const std::map<int, ProcessInfo>& snapshot,
    bool eventStreamHealthy,
    bool privilegedVisibility) {
    ProcessReconciliationResult result;
    if (!stats_.seeded) {
        seed(snapshot, 0U, 0U);
        return result;
    }

    std::set<std::string> liveSnapshotOnlyKeys;
    std::set<std::string> liveConflictKeys;
    std::set<std::string> liveEventOnlyKeys;

    for (const auto& [pid, currentInput] : snapshot) {
        ProcessInfo current = currentInput;
        current.pid = pid;
        const std::string currentKey = identityKey(current);
        auto tracked = tracked_.find(pid);
        if (tracked == tracked_.end()) {
            const bool preexisting = current.startTimeTicks > 0U &&
                stats_.subscriptionBootTicks > 0U &&
                current.startTimeTicks <= stats_.subscriptionBootTicks;
            TrackedProcessState state;
            state.process = current;
            state.origin = preexisting ? ProcessTrackingOrigin::InitialSnapshot
                                       : ProcessTrackingOrigin::SnapshotReconciled;
            state.lastEventSequence = stats_.seedEventSequence;
            tracked_.emplace(pid, state);

            ProcessReconciliationIssue issue;
            issue.process = current;
            issue.consecutiveScans = ++snapshotOnlyCounts_[currentKey];
            liveSnapshotOnlyKeys.insert(currentKey);
            if (preexisting) {
                ++stats_.preexistingRestored;
                issue.kind = "preexisting-restored";
                issue.reason = "process predates CN_PROC subscription and was restored from /proc";
                issue.severity = Severity::Info;
                issue.active = false;
            } else {
                ++stats_.snapshotReconciled;
                const bool readable = metadataReadable(current);
                issue.kind = readable ? "snapshot-only" : "metadata-incomplete";
                issue.reason = readable
                    ? "process began after CN_PROC subscription without a retained lifecycle event"
                    : "process began after CN_PROC subscription and metadata is incomplete";
                if (!readable) {
                    issue.severity = eventStreamHealthy && privilegedVisibility &&
                        issue.consecutiveScans >= escalationScans_
                        ? Severity::High : Severity::Medium;
                } else {
                    issue.severity = eventStreamHealthy &&
                        issue.consecutiveScans >= escalationScans_
                        ? Severity::Medium : Severity::Low;
                }
                issue.active = true;
            }
            appendIssue(result, std::move(issue));
            continue;
        }

        const ProcessInfo previous = tracked->second.process;
        const bool identityChanged = previous.startTimeTicks > 0U &&
            current.startTimeTicks > 0U &&
            previous.startTimeTicks != current.startTimeTicks;
        if (identityChanged) {
            const std::string conflictKey = identityKey(previous) + "->" + currentKey;
            const unsigned int count = ++identityConflictCounts_[conflictKey];
            liveConflictKeys.insert(conflictKey);
            ++stats_.identityReplacements;

            ProcessReconciliationIssue issue;
            issue.kind = "pid-reuse";
            issue.reason = "PID start time changed without a matching retained lifecycle event";
            issue.process = current;
            issue.previousProcess = previous;
            issue.consecutiveScans = count;
            issue.severity = eventStreamHealthy && count >= escalationScans_
                ? Severity::Medium : Severity::Low;
            issue.active = true;
            appendIssue(result, std::move(issue));

            tracked->second.process = current;
            tracked->second.origin = ProcessTrackingOrigin::SnapshotReconciled;
            tracked->second.lastEventSequence = stats_.seedEventSequence;
            continue;
        }

        tracked->second.process = current;
        if (tracked->second.origin == ProcessTrackingOrigin::SnapshotReconciled) {
            const bool preexisting = current.startTimeTicks > 0U &&
                stats_.subscriptionBootTicks > 0U &&
                current.startTimeTicks <= stats_.subscriptionBootTicks;
            if (!preexisting) {
                const unsigned int count = ++snapshotOnlyCounts_[currentKey];
                liveSnapshotOnlyKeys.insert(currentKey);
                ProcessReconciliationIssue issue;
                issue.process = current;
                issue.consecutiveScans = count;
                const bool readable = metadataReadable(current);
                issue.kind = readable ? "snapshot-only" : "metadata-incomplete";
                issue.reason = readable
                    ? "process remains visible only through snapshot reconciliation"
                    : "snapshot-reconciled process still has incomplete metadata";
                if (!readable) {
                    issue.severity = eventStreamHealthy && privilegedVisibility &&
                        count >= escalationScans_ ? Severity::High : Severity::Medium;
                } else {
                    issue.severity = eventStreamHealthy && count >= escalationScans_
                        ? Severity::Medium : Severity::Low;
                }
                issue.active = true;
                appendIssue(result, std::move(issue));
            }
        }
    }

    std::vector<int> prune;
    for (const auto& [pid, state] : tracked_) {
        if (snapshot.find(pid) != snapshot.end()) continue;
        const std::string key = identityKey(state.process);
        const unsigned int count = ++eventOnlyCounts_[key];
        liveEventOnlyKeys.insert(key);
        if (count >= stalePruneScans_) {
            ProcessReconciliationIssue issue;
            issue.kind = "stale-event-entry";
            issue.reason = "event-derived process is absent from /proc and was pruned as stale";
            issue.process = state.process;
            issue.consecutiveScans = count;
            issue.severity = Severity::Info;
            issue.active = false;
            appendIssue(result, std::move(issue));
            prune.push_back(pid);
        }
    }
    for (int pid : prune) {
        const auto existing = tracked_.find(pid);
        if (existing != tracked_.end()) {
            eventOnlyCounts_.erase(identityKey(existing->second.process));
            tracked_.erase(existing);
            ++stats_.staleEntriesPruned;
        }
    }

    auto eraseInactive = [](auto& counts, const std::set<std::string>& active) {
        for (auto iterator = counts.begin(); iterator != counts.end();) {
            if (active.find(iterator->first) == active.end()) iterator = counts.erase(iterator);
            else ++iterator;
        }
    };
    eraseInactive(snapshotOnlyCounts_, liveSnapshotOnlyKeys);
    eraseInactive(identityConflictCounts_, liveConflictKeys);
    eraseInactive(eventOnlyCounts_, liveEventOnlyKeys);

    stats_.activeIssues = result.activeIssueCount;
    stats_.trackedProcesses = tracked_.size();
    return result;
}

} // namespace rescue
