#pragma once

#include "rescue/process_events.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

enum class ProcessTrackingOrigin {
    InitialSnapshot,
    ForkEvent,
    ExecEvent,
    SnapshotReconciled
};

const char* processTrackingOriginName(ProcessTrackingOrigin origin);

struct TrackedProcessState {
    ProcessInfo process;
    ProcessTrackingOrigin origin{ProcessTrackingOrigin::InitialSnapshot};
    std::uint64_t lastEventSequence{0};
};

struct ProcessReconciliationIssue {
    std::string kind;
    std::string reason;
    ProcessInfo process;
    ProcessInfo previousProcess;
    unsigned int consecutiveScans{0};
    Severity severity{Severity::Info};
    bool active{false};
};

struct ProcessReconciliationStats {
    bool seeded{false};
    std::uint64_t subscriptionBootTicks{0};
    std::uint64_t seedEventSequence{0};
    std::uint64_t seedCount{0};
    std::uint64_t processEventsApplied{0};
    std::uint64_t threadLifecycleEventsIgnored{0};
    std::uint64_t snapshotReconciled{0};
    std::uint64_t preexistingRestored{0};
    std::uint64_t identityReplacements{0};
    std::uint64_t staleEntriesPruned{0};
    std::uint64_t activeIssues{0};
    std::uint64_t trackedProcesses{0};
};

struct ProcessReconciliationResult {
    std::vector<ProcessReconciliationIssue> issues;
    Severity highestActiveSeverity{Severity::Info};
    std::size_t activeIssueCount{0};
    std::size_t informationalCount{0};
};

class ProcessReconciler {
public:
    ProcessReconciler(unsigned int escalationScans = 3U,
                      unsigned int stalePruneScans = 2U,
                      std::size_t maximumDetails = 16U);

    void seed(const std::map<int, ProcessInfo>& snapshot,
              std::uint64_t subscriptionBootTicks,
              std::uint64_t eventSequence);
    void reset();
    void applyEvent(const ProcessEventRecord& event);
    ProcessReconciliationResult reconcile(const std::map<int, ProcessInfo>& snapshot,
                                           bool eventStreamHealthy,
                                           bool privilegedVisibility);

    bool seeded() const { return stats_.seeded; }
    const ProcessReconciliationStats& stats() const { return stats_; }
    const std::map<int, TrackedProcessState>& tracked() const { return tracked_; }

private:
    static bool metadataReadable(const ProcessInfo& process);
    static std::string identityKey(const ProcessInfo& process);
    static int processIdForEvent(const ProcessEventRecord& event);
    static bool isThreadLifecycleEvent(const ProcessEventRecord& event);
    void upsertFromEvent(const ProcessEventRecord& event, ProcessTrackingOrigin origin);
    void appendIssue(ProcessReconciliationResult& result, ProcessReconciliationIssue issue);

    unsigned int escalationScans_{3U};
    unsigned int stalePruneScans_{2U};
    std::size_t maximumDetails_{16U};
    std::map<int, TrackedProcessState> tracked_;
    std::map<std::string, unsigned int> snapshotOnlyCounts_;
    std::map<std::string, unsigned int> identityConflictCounts_;
    std::map<std::string, unsigned int> eventOnlyCounts_;
    ProcessReconciliationStats stats_;
};

} // namespace rescue
