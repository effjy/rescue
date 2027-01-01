#include "rescue/process_reconciliation.hpp"

#include <cstdlib>
#include <iostream>
#include <map>
#include <string>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

rescue::ProcessInfo process(int pid, std::uint64_t start, const std::string& name,
                            const std::string& executable = "/usr/bin/test") {
    rescue::ProcessInfo value;
    value.pid = pid;
    value.parentPid = 1;
    value.uid = pid == 1449 ? 0 : 1000;
    value.startTimeTicks = start;
    value.name = name;
    value.exe = executable;
    value.commandLine = executable;
    value.cgroup = pid == 1449 ? "/system.slice/sentinel-daemon.service"
                               : "/user.slice/firefox.scope";
    return value;
}

rescue::ProcessEventRecord event(rescue::ProcessEventKind kind, int tgid, int taskPid,
                                 std::uint64_t sequence,
                                 const rescue::ProcessInfo& info = {}) {
    rescue::ProcessEventRecord value;
    value.kind = kind;
    value.pid = tgid;
    value.tgid = tgid;
    value.taskPid = taskPid;
    value.taskTgid = tgid;
    value.sequence = sequence;
    value.process = info;
    return value;
}

} // namespace

int main() {
    // Owner field report: long-running sentinel and Firefox processes predated the
    // collector subscription. Thread exits must not remove their TGIDs.
    std::map<int, rescue::ProcessInfo> initial{
        {1449, process(1449, 100U, "sentinel-daemon", "/usr/local/sbin/sentinel-daemon")},
        {4666, process(4666, 110U, "firefox", "/snap/firefox/firefox")},
        {4757, process(4757, 111U, "firefox", "/snap/firefox/firefox")},
        {4825, process(4825, 112U, "firefox", "/snap/firefox/firefox")},
        {5016, process(5016, 113U, "firefox", "/snap/firefox/firefox")}
    };
    rescue::ProcessReconciler reconciler(3U, 2U, 16U);
    reconciler.seed(initial, 200U, 50U);

    reconciler.applyEvent(event(rescue::ProcessEventKind::Exit, 4666, 4701, 51U));
    expect(reconciler.tracked().find(4666) != reconciler.tracked().end(),
           "worker-thread exit does not erase the Firefox process");
    expect(reconciler.stats().threadLifecycleEventsIgnored == 1U,
           "thread lifecycle event is counted explicitly");
    auto result = reconciler.reconcile(initial, true, true);
    expect(result.activeIssueCount == 0U,
           "preexisting fully attributable processes remain reconciled without an alert");

    reconciler.applyEvent(event(rescue::ProcessEventKind::Exit, 4666, 4666, 52U));
    expect(reconciler.tracked().find(4666) == reconciler.tracked().end(),
           "leader exit removes the process identity");
    result = reconciler.reconcile(initial, true, true);
    expect(result.activeIssueCount == 0U && reconciler.stats().preexistingRestored == 1U,
           "a pre-subscription process removed by stale telemetry is restored informationally");

    // A readable process born after subscription but absent from events is a low
    // telemetry discrepancy first, then medium if it persists. It is never HIGH
    // merely because CN_PROC missed it.
    auto postSubscription = initial;
    postSubscription.emplace(6000, process(6000, 300U, "readable-worker"));
    result = reconciler.reconcile(postSubscription, true, true);
    expect(result.activeIssueCount == 1U &&
               result.highestActiveSeverity == rescue::Severity::Low,
           "readable post-subscription snapshot-only process begins LOW");
    (void)reconciler.reconcile(postSubscription, true, true);
    result = reconciler.reconcile(postSubscription, true, true);
    expect(result.highestActiveSeverity == rescue::Severity::Medium,
           "persistent readable event omission escalates only to MEDIUM");

    // Incomplete metadata under privileged healthy collection can eventually be
    // HIGH, preserving the hidden-process heuristic for genuinely unexplained cases.
    rescue::ProcessReconciler incomplete(3U, 2U, 16U);
    incomplete.seed(initial, 200U, 50U);
    auto suspicious = initial;
    rescue::ProcessInfo unreadable;
    unreadable.pid = 7000;
    unreadable.parentPid = -1;
    unreadable.uid = -1;
    suspicious.emplace(7000, unreadable);
    result = incomplete.reconcile(suspicious, true, true);
    expect(result.highestActiveSeverity == rescue::Severity::Medium,
           "incomplete process metadata begins MEDIUM");
    (void)incomplete.reconcile(suspicious, true, true);
    result = incomplete.reconcile(suspicious, true, true);
    expect(result.highestActiveSeverity == rescue::Severity::High,
           "persistent incomplete metadata can escalate to HIGH");

    // Event-only state is telemetry staleness, not a hidden-process verdict.
    rescue::ProcessReconciler stale(3U, 2U, 16U);
    stale.seed(initial, 200U, 50U);
    const auto started = process(8000, 400U, "short-lived");
    stale.applyEvent(event(rescue::ProcessEventKind::Exec, 8000, 8000, 51U, started));
    result = stale.reconcile(initial, true, true);
    expect(result.activeIssueCount == 0U && stale.tracked().find(8000) != stale.tracked().end(),
           "event-only entry is tolerated for one reconciliation interval");
    result = stale.reconcile(initial, true, true);
    expect(result.activeIssueCount == 0U && stale.tracked().find(8000) == stale.tracked().end() &&
               stale.stats().staleEntriesPruned == 1U,
           "stale event-only entry is pruned without an active security finding");

    if (failures != 0) return EXIT_FAILURE;
    std::cout << "Process reconciliation tests passed.\n";
    return EXIT_SUCCESS;
}
