#include "rescue/investigation.hpp"

#include <ctime>
#include <iostream>
#include <map>
#include <string>
#include <vector>

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

rescue::Observation makeObservation(std::uint64_t sequence, int pid,
                                    std::uint64_t ticks,
                                    rescue::Severity severity,
                                    const std::string& source,
                                    const std::string& message) {
    rescue::Observation observation;
    observation.sequence = sequence;
    observation.wallTime = rescue::WallClock::now();
    observation.pid = pid;
    observation.severity = severity;
    observation.source = source;
    observation.message = message;
    observation.attributes.emplace("start_time_ticks", std::to_string(ticks));
    return observation;
}

void testIdentityBoundInvestigation() {
    rescue::CollectorSnapshot snapshot;

    rescue::ProcessInfo root;
    root.pid = 1;
    root.parentPid = 0;
    root.uid = 0;
    root.startTimeTicks = 1U;
    root.name = "systemd";
    root.exe = "/usr/lib/systemd/systemd";

    rescue::ProcessInfo parent;
    parent.pid = 50;
    parent.parentPid = 1;
    parent.uid = 1000;
    parent.startTimeTicks = 500U;
    parent.name = "shell";
    parent.exe = "/usr/bin/bash";

    rescue::ProcessInfo process;
    process.pid = 100;
    process.parentPid = 50;
    process.uid = 1000;
    process.startTimeTicks = 1000U;
    process.name = "demo";
    process.exe = "/usr/bin/demo";
    process.commandLine = "demo --serve";
    process.netNamespace = "net:[123]";
    process.cgroup = "/user.slice/demo.service";

    snapshot.processes.emplace(root.pid, root);
    snapshot.processes.emplace(parent.pid, parent);
    snapshot.processes.emplace(process.pid, process);
    snapshot.persistence.packageIntegrity.emplace(process.exe, "ok");

    rescue::ExecutableMapping wx;
    wx.pid = process.pid;
    wx.processStartTimeTicks = process.startTimeTicks;
    wx.startAddress = 0x1000U;
    wx.endAddress = 0x2000U;
    wx.readable = true;
    wx.writable = true;
    wx.executable = true;
    wx.privateMapping = true;
    wx.kind = rescue::ExecutableMappingKind::Anonymous;

    rescue::ExecutableMapping deleted = wx;
    deleted.startAddress = 0x3000U;
    deleted.endAddress = 0x5000U;
    deleted.writable = false;
    deleted.deleted = true;
    deleted.kind = rescue::ExecutableMappingKind::Deleted;
    deleted.path = "/tmp/old-plugin.so (deleted)";

    rescue::ExecutableMapping wrongIdentity = wx;
    wrongIdentity.processStartTimeTicks = 999U;
    snapshot.memoryMaps.records = {wx, deleted, wrongIdentity};

    rescue::NetworkSocket socket;
    socket.protocol = "tcp4";
    socket.localEndpoint = "127.0.0.1:4000";
    socket.remoteEndpoint = "203.0.113.10:443";
    socket.state = "ESTABLISHED";
    socket.connected = true;
    rescue::SocketOwner owner;
    owner.pid = process.pid;
    owner.processName = process.name;
    owner.executable = process.exe;
    socket.owners.push_back(owner);
    snapshot.sockets.records.push_back(socket);

    std::map<std::string, rescue::Finding> findings;
    findings.emplace("memory-wx:100:1000",
                     rescue::Finding{rescue::Severity::Medium, "memory",
                                     "Writable+executable memory", std::time(nullptr),
                                     std::time(nullptr), true});
    findings.emplace("wrong",
                     rescue::Finding{rescue::Severity::High, "memory",
                                     "Wrong identity finding", std::time(nullptr),
                                     std::time(nullptr), true});

    std::map<std::string, rescue::ObservationContext> contexts;
    rescue::ObservationContext exact;
    exact.pid = process.pid;
    exact.attributes.emplace("start_time_ticks", "1000");
    contexts.emplace("memory-wx:100:1000", exact);
    rescue::ObservationContext wrong;
    wrong.pid = process.pid;
    wrong.attributes.emplace("start_time_ticks", "999");
    contexts.emplace("wrong", wrong);

    rescue::IncidentCase incident;
    incident.id = "pid:100:1000:executable-memory-network";
    incident.pid = process.pid;
    incident.severity = rescue::Severity::High;
    incident.summary = "Memory plus network";
    incident.evidenceSequences = {7U, 8U};
    rescue::IncidentCase pidOnlyIncident;
    pidOnlyIncident.id = "pid:100:111:kernel-network-burst";
    pidOnlyIncident.pid = process.pid;
    pidOnlyIncident.severity = rescue::Severity::Medium;
    pidOnlyIncident.summary = "Incident from a reused PID identity";
    pidOnlyIncident.evidenceSequences = {9U};
    rescue::IncidentCase archiveEvidenceIncident;
    archiveEvidenceIncident.id = "pid:100:archive-evidence-only";
    archiveEvidenceIncident.pid = process.pid;
    archiveEvidenceIncident.severity = rescue::Severity::Medium;
    archiveEvidenceIncident.summary = "Incident proven by an exact archive sequence outside display retention";
    archiveEvidenceIncident.evidenceSequences = {6U};
    std::map<std::string, rescue::IncidentCase> incidents{
        {incident.id, incident}, {pidOnlyIncident.id, pidOnlyIncident},
        {archiveEvidenceIncident.id, archiveEvidenceIncident}};

    std::vector<rescue::Observation> observations;
    observations.push_back(makeObservation(7U, process.pid, 1000U,
                                           rescue::Severity::Medium, "memory", "W+X"));
    observations.push_back(makeObservation(8U, process.pid, 1000U,
                                           rescue::Severity::Info, "network", "Connected"));
    observations.push_back(makeObservation(9U, process.pid, 999U,
                                           rescue::Severity::High, "process", "Old PID identity"));

    const std::set<std::uint64_t> exactArchiveSequences{6U, 7U, 8U};
    const auto result = rescue::buildProcessInvestigation(
        snapshot, process.pid, process.startTimeTicks, findings, contexts,
        incidents, observations, rescue::InvestigationLimits{},
        &exactArchiveSequences);

    expect(result.processPresent && result.process.exe == process.exe,
           "current exact process identity is retained");
    expect(result.ancestry.size() == 2U && result.ancestry[0].pid == parent.pid &&
               result.ancestry[1].pid == root.pid,
           "ancestry is nearest-parent first and bounded");
    expect(result.packageIntegrityState == "ok",
           "package integrity state is joined by executable path");
    expect(result.mappings.size() == 2U,
           "memory mappings from a reused PID identity are excluded");
    expect(result.unexplainedWritableExecutableMappings == 1U &&
               result.deletedExecutableMappings == 1U,
           "W+X and deleted mapping counts remain distinct");
    expect(result.sockets.size() == 1U,
           "same-snapshot socket ownership is joined to the process");
    expect(result.findings.size() == 1U &&
               result.findings.front().key == "memory-wx:100:1000",
           "active findings require exact PID/start-time context");
    expect(result.incidents.size() == 2U &&
               result.incidentsOmittedWithoutExactIdentity == 1U,
           "incidents accept exact identity or independently retained archive-sequence proof");
    expect(result.observations.size() == 2U &&
               result.observations.front().sequence == 7U &&
               result.observations.back().sequence == 8U &&
               result.pidOnlyObservationsOmitted == 1U,
           "observation history is exact-identity bound and reports omissions");

    const std::string text = rescue::formatProcessInvestigation(result, 100U);
    expect(text.find("Identity: PID 100 / start_time_ticks 1000") != std::string::npos &&
               text.find("evidence sequences: 7 8") != std::string::npos &&
               text.find("Trust note") != std::string::npos,
           "text output carries identity, evidence references, and trust language");
}

void testBoundsAndCycle() {
    rescue::CollectorSnapshot snapshot;
    rescue::ProcessInfo process;
    process.pid = 10;
    process.parentPid = 11;
    process.startTimeTicks = 10U;
    process.name = "a";
    rescue::ProcessInfo parent;
    parent.pid = 11;
    parent.parentPid = 10;
    parent.startTimeTicks = 11U;
    parent.name = "b";
    snapshot.processes.emplace(10, process);
    snapshot.processes.emplace(11, parent);

    rescue::InvestigationLimits limits;
    limits.maximumAncestry = 8U;
    const auto result = rescue::buildProcessInvestigation(
        snapshot, 10, 10U, {}, {}, {}, {}, limits);
    expect(result.ancestryCycle,
           "ancestry cycles are rejected rather than followed indefinitely");

    const auto reused = rescue::buildProcessInvestigation(
        snapshot, 10, 999U, {}, {}, {}, {}, limits);
    expect(!reused.processPresent && reused.process.pid == 10 &&
               reused.startTimeTicks == 999U,
           "PID reuse mismatch is represented as a non-current identity");

    rescue::NetworkSocket reusedSocket;
    rescue::SocketOwner owner;
    owner.pid = 10;
    reusedSocket.owners.push_back(owner);
    snapshot.sockets.records.push_back(reusedSocket);
    const auto reusedWithSocket = rescue::buildProcessInvestigation(
        snapshot, 10, 999U, {}, {}, {}, {}, limits);
    expect(reusedWithSocket.sockets.empty(),
           "an exited or reused identity cannot inherit current PID-only sockets");
}

void testSuspiciousMappingPriority() {
    rescue::CollectorSnapshot snapshot;
    rescue::ProcessInfo process;
    process.pid = 77;
    process.startTimeTicks = 7700U;
    process.exe = "/usr/bin/demo";
    snapshot.processes.emplace(process.pid, process);

    rescue::ExecutableMapping ordinary;
    ordinary.pid = process.pid;
    ordinary.processStartTimeTicks = process.startTimeTicks;
    ordinary.startAddress = 0x1000U;
    ordinary.endAddress = 0x2000U;
    ordinary.readable = true;
    ordinary.executable = true;
    ordinary.privateMapping = true;
    ordinary.kind = rescue::ExecutableMappingKind::File;
    ordinary.path = "/usr/lib/libordinary.so";

    rescue::ExecutableMapping suspicious = ordinary;
    suspicious.startAddress = 0x9000U;
    suspicious.endAddress = 0xa000U;
    suspicious.writable = true;
    suspicious.kind = rescue::ExecutableMappingKind::Anonymous;
    suspicious.path.clear();
    snapshot.memoryMaps.records = {ordinary, suspicious};

    rescue::InvestigationLimits limits;
    limits.maximumMappings = 1U;
    const auto result = rescue::buildProcessInvestigation(
        snapshot, process.pid, process.startTimeTicks, {}, {}, {}, {}, limits);
    expect(result.mappings.size() == 1U && result.mappings.front().writable &&
               result.mappingsTruncated,
           "bounded mapping rows retain suspicious mappings before ordinary executable rows");
}

} // namespace

int main() {
    testIdentityBoundInvestigation();
    testBoundsAndCycle();
    testSuspiciousMappingPriority();
    if (failures != 0) {
        std::cerr << failures << " investigation test(s) failed\n";
        return 1;
    }
    std::cout << "All Rescue investigation tests passed.\n";
    return 0;
}
