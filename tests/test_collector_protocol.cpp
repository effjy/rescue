#include "rescue/collector_protocol.hpp"

#include <cstdlib>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>
#include <vector>
#include <sys/socket.h>
#include <pthread.h>
#include <unistd.h>

namespace {

int failures = 0;
volatile std::sig_atomic_t interruptCount = 0;

void interruptHandler(int) {
    ++interruptCount;
}

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

bool replaceOne(std::string& value, const std::string& from,
                const std::string& to) {
    const auto position = value.find(from);
    if (position == std::string::npos) return false;
    value.replace(position, from.size(), to);
    return true;
}

rescue::CollectorSnapshot sampleSnapshot() {
    rescue::CollectorSnapshot snapshot;
    snapshot.collectorSequence = 42;
    snapshot.capturedUnixMs = 123456789;
    snapshot.collectorPid = 100;
    snapshot.collectorUid = 0;
    snapshot.collectorSessionId = "123e4567-e89b-42d3-a456-426614174000";
    snapshot.collectorStartedUnixMs = 123450000;
    snapshot.collectorUptimeMs = 6789U;
    snapshot.collectorRequestsServed = 12U;
    snapshot.collectorResponseFailures = 1U;
    snapshot.processEventAvailable = true;
    snapshot.processEventSubscribed = true;
    snapshot.processEventSequence = 77U;
    snapshot.processEventSubscriptionBootTicks = 555000U;
    snapshot.processEventDropped = 4U;
    snapshot.processEventKernelSequenceGaps = 2U;
    snapshot.processEventSocketDrops = 1U;
    snapshot.processEventRingEvictions = 3U;
    snapshot.processEventOverruns = 1U;
    snapshot.processEventReceiveBufferBytes = 33554432U;
    rescue::ProcessInfo process;
    process.pid = 10;
    process.parentPid = 1;
    process.uid = 1000;
    process.tracerPid = 0;
    process.startTimeTicks = 123456U;
    process.name = "test process";
    process.exe = "/tmp/test\tname";
    process.commandLine = "/tmp/test name --fixture";
    process.netNamespace = "net:[4026531993]";
    process.cgroup = "/user.slice/test.scope";
    rescue::ProcessInfo parent;
    parent.pid = 1;
    parent.parentPid = 0;
    parent.uid = 0;
    parent.startTimeTicks = 1U;
    parent.name = "init";
    parent.commandLine = "/sbin/init";
    parent.exe = "/sbin/init";
    parent.netNamespace = "net:[4026531993]";
    parent.cgroup = "/init.scope";
    snapshot.processes.emplace(parent.pid, parent);
    snapshot.processes.emplace(process.pid, process);
    rescue::ExecutableMapping mapping;
    mapping.pid = 10;
    mapping.processStartTimeTicks = 123456U;
    mapping.startAddress = 0x70000000U;
    mapping.endAddress = 0x70001000U;
    mapping.fileOffset = 0U;
    mapping.inode = 77U;
    mapping.readable = true;
    mapping.writable = true;
    mapping.executable = true;
    mapping.privateMapping = true;
    mapping.deleted = true;
    mapping.kind = rescue::ExecutableMappingKind::Memfd;
    mapping.device = "00:01";
    mapping.path = "/memfd:fixture (deleted)";
    snapshot.memoryMaps.records.push_back(mapping);
    snapshot.memoryMaps.processesConsidered = 2U;
    snapshot.memoryMaps.processesScanned = 2U;
    snapshot.memoryMaps.linesScanned = 5U;
    snapshot.memoryMaps.executableMappings = 1U;
    snapshot.memoryMaps.memfdExecutableMappings = 1U;
    snapshot.memoryMaps.deletedExecutableMappings = 0U;
    snapshot.memoryMaps.writableExecutableMappings = 1U;
    snapshot.sockets.listeners = {"tcp 0.0.0.0:22", "udp [::]:53"};
    snapshot.sockets.remotes = {"tcp 192.0.2.1:443"};
    snapshot.sockets.established = 1;
    rescue::NetworkSocket socket;
    socket.protocol = "tcp4";
    socket.localEndpoint = "127.0.0.1:50000";
    socket.remoteEndpoint = "192.0.2.1:443";
    socket.state = "ESTABLISHED";
    socket.inode = 12345;
    socket.socketUid = 1000;
    socket.connected = true;
    rescue::SocketOwner owner;
    owner.pid = 10;
    owner.startTimeTicks = 123456U;
    owner.parentPid = 1;
    owner.uid = 1000;
    owner.processName = "test process";
    owner.executable = "/tmp/test\tname";
    owner.parentName = "init";
    owner.parentExecutable = "/sbin/init";
    owner.netNamespace = "net:[4026531993]";
    owner.cgroup = "/user.slice/test.scope";
    socket.owners.push_back(owner);
    snapshot.sockets.records.push_back(socket);
    snapshot.sockets.attributed = 1;
    snapshot.modules = {"a", "b"};
    snapshot.mounts = {"/ [ext4] <- /dev/test"};
    snapshot.criticalHashes = {{"/etc/passwd", "sha256:value"}};
    snapshot.sysctls = {{"kernel.kptr_restrict", "2"}};
    snapshot.persistence.entries = {{"systemd-system|/etc/systemd/system/example.service",
                                     "sha256:value;category=systemd-system"}};
    snapshot.persistence.packageIntegrity = {{"systemd-system|/etc/systemd/system/example.service",
                                              "ok;package=example;md5=value"}};
    snapshot.persistence.surfaceCoverage = {
        {"/etc/systemd/system", "systemd-system", true,
         rescue::PersistenceSurfaceCoverageState::Observed,
         "configured persistence surface was enumerated within the current bound", 1U, 0U},
        {"/etc/ld.so.preload", "dynamic-loader", false,
         rescue::PersistenceSurfaceCoverageState::Supported,
         "surface is supported but the configured path is absent on this host", 0U, 0U}
    };
    snapshot.persistence.surfaceCoverageOmitted = 2U;
    snapshot.persistence.scannedEntries = 12;
    snapshot.persistence.truncatedEntries = 1;
    snapshot.persistence.packageMetadataLines = 50;
    snapshot.persistence.packageFilesChecked = 1;
    snapshot.persistence.packageBackend = "dpkg-md5sums";
    snapshot.resourceMeters.sampledUnixMs = 123456790;
    snapshot.resourceMeters.previousSampledUnixMs = 123451790;
    snapshot.resourceMeters.deltaWindowMs = 5000U;
    snapshot.resourceMeters.deltaWindowReady = true;
    snapshot.resourceMeters.deltaValuesCompared = 1U;
    rescue::ResourceMeterRecord meter;
    meter.id = "cgroup.cpu:/";
    meter.family = "cgroup-v2-cpu";
    meter.domain = "cpu";
    meter.source = "/sys/fs/cgroup/cpu.stat";
    meter.state = rescue::ResourceMeterCoverageState::Observed;
    meter.reason = "fixture";
    meter.principalSetId = "cgroup.principals:/user.slice/test.scope";
    meter.scopeDeltaBindingState = rescue::ResourceMeterScopeDeltaBindingState::StableExact;
    meter.scopeDeltaBindingPrincipalSetId = meter.principalSetId;
    meter.scopeDeltaBindingReason = "fixture stable exact membership across delta window";
    meter.previousPrincipalCount = 1U;
    meter.currentPrincipalCount = 1U;
    meter.values = {{"usage_usec", 123U}};
    rescue::ResourceMeterValueDelta meterDelta;
    meterDelta.key = "usage_usec";
    meterDelta.state = rescue::ResourceMeterDeltaState::CounterDelta;
    meterDelta.previousValue = 100U;
    meterDelta.currentValue = 123U;
    meterDelta.magnitude = 23U;
    meter.deltas.push_back(meterDelta);
    rescue::ResourceMeterPrincipalSet principalSet;
    principalSet.id = "cgroup.principals:/user.slice/test.scope";
    principalSet.cgroup = "/user.slice/test.scope";
    principalSet.source = "/sys/fs/cgroup/user.slice/test.scope/cgroup.procs";
    principalSet.state = rescue::ResourceMeterPrincipalSetState::Exact;
    principalSet.reason = "fixture exact membership";
    rescue::ResourceMeterPrincipal principal;
    principal.pid = 10;
    principal.startTimeTicks = 123456U;
    principal.uid = 1000;
    principal.processName = "test process";
    principal.executable = "/tmp/test\tname";
    principalSet.principals.push_back(principal);
    snapshot.resourceMeters.principalSets.push_back(principalSet);
    snapshot.resourceMeters.attributionAssessmentComplete = true;
    snapshot.resourceMeters.records.push_back(meter);
    snapshot.resourceMeters.cgroupsConsidered = 1U;
    snapshot.resourceMeters.cgroupsSampled = 1U;
    snapshot.resourceMeters.assessmentComplete = true;
    snapshot.kernelTaint = 0;
    return snapshot;
}

void testFrames() {
    std::string error;
    const rescue::CollectorFrame original{rescue::CollectorMessageType::SnapshotResponse,
                                          7, "{\"ok\":true}"};
    const auto bytes = rescue::encodeCollectorFrame(original, 4096, error);
    expect(!bytes.empty(), "collector frame encodes");
    rescue::CollectorFrame decoded;
    expect(rescue::decodeCollectorFrame(bytes.data(), bytes.size(), 4096, decoded, error),
           "collector frame decodes");
    expect(decoded.type == original.type && decoded.sequence == original.sequence &&
               decoded.payload == original.payload,
           "collector frame round-trip preserves fields");

    auto badMagic = bytes;
    badMagic[0] ^= 0xffU;
    expect(!rescue::decodeCollectorFrame(badMagic.data(), badMagic.size(), 4096, decoded, error),
           "bad frame magic is rejected");

    auto badVersion = bytes;
    badVersion[5] ^= 1U;
    expect(!rescue::decodeCollectorFrame(badVersion.data(), badVersion.size(), 4096, decoded, error),
           "unsupported protocol version is rejected");

    auto badLength = bytes;
    badLength[19] ^= 1U;
    expect(!rescue::decodeCollectorFrame(badLength.data(), badLength.size(), 4096, decoded, error),
           "inconsistent payload length is rejected");

    expect(!rescue::decodeCollectorFrame(bytes.data(), 4, 4096, decoded, error),
           "truncated frame is rejected");

    const rescue::CollectorFrame processFrame{
        rescue::CollectorMessageType::ProcessEventsResponse, 9, "batch"};
    const auto processBytes = rescue::encodeCollectorFrame(processFrame, 4096, error);
    expect(!processBytes.empty() &&
               rescue::decodeCollectorFrame(processBytes.data(), processBytes.size(), 4096,
                                            decoded, error) &&
               decoded.type == rescue::CollectorMessageType::ProcessEventsResponse,
           "process-event protocol frame round-trips");

    const rescue::CollectorFrame leaseFrame{
        rescue::CollectorMessageType::WatchLeaseRequest, 10, "{}"};
    const auto leaseBytes = rescue::encodeCollectorFrame(leaseFrame, 4096, error);
    expect(!leaseBytes.empty() &&
               rescue::decodeCollectorFrame(leaseBytes.data(), leaseBytes.size(), 4096,
                                            decoded, error) &&
               decoded.type == rescue::CollectorMessageType::WatchLeaseRequest,
           "watch-lease protocol frame round-trips");

    rescue::CollectorFrame oversized{rescue::CollectorMessageType::SnapshotResponse, 8,
                                      std::string(5000, 'x')};
    expect(rescue::encodeCollectorFrame(oversized, 4096, error).empty(),
           "oversized payload is rejected before transmission");
}


void testFragmentedTransport() {
    int descriptors[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, descriptors) != 0) {
        expect(false, "fragmented transport socketpair is available");
        return;
    }

    std::string payload;
    payload.resize(900000U);
    for (std::size_t index = 0; index < payload.size(); ++index) {
        payload[index] = static_cast<char>('A' + (index % 23U));
    }
    const rescue::CollectorFrame original{
        rescue::CollectorMessageType::SnapshotResponse, 77U, payload};
    bool sent = false;
    std::string sendError;
    std::thread sender([&]() {
        sent = rescue::sendCollectorFrame(descriptors[0], original, 2U * 1024U * 1024U,
                                          sendError);
        ::close(descriptors[0]);
    });

    rescue::CollectorFrame decoded;
    std::string receiveError;
    const bool received = rescue::receiveCollectorFrame(
        descriptors[1], 2U * 1024U * 1024U, decoded, receiveError);
    ::close(descriptors[1]);
    sender.join();

    if (!sent) std::cerr << "fragment send error: " << sendError << '\n';
    if (!received) std::cerr << "fragment receive error: " << receiveError << '\n';
    expect(sent, "large collector frame is fragmented and sent");
    expect(received, "fragmented collector frame is reassembled");
    expect(decoded.type == original.type && decoded.sequence == original.sequence &&
               decoded.payload == original.payload,
           "fragmented transport preserves the logical frame exactly");
}


void testInterruptedReceiveRetries() {
    int descriptors[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, descriptors) != 0) {
        expect(false, "interrupted receive socketpair is available");
        return;
    }

    struct sigaction action{};
    action.sa_handler = interruptHandler;
    ::sigemptyset(&action.sa_mask);
    action.sa_flags = 0;
    struct sigaction previous{};
    if (::sigaction(SIGUSR1, &action, &previous) != 0) {
        expect(false, "SIGUSR1 test handler installs");
        ::close(descriptors[0]);
        ::close(descriptors[1]);
        return;
    }

    interruptCount = 0;
    const pthread_t receiverThread = ::pthread_self();
    const rescue::CollectorFrame original{
        rescue::CollectorMessageType::PongResponse, 91U, "after-eintr"};
    bool sent = false;
    std::string sendError;
    std::thread sender([&]() {
        ::usleep(50000U);
        (void)::pthread_kill(receiverThread, SIGUSR1);
        ::usleep(50000U);
        sent = rescue::sendCollectorFrame(descriptors[0], original, 4096U, sendError);
        ::close(descriptors[0]);
    });

    rescue::CollectorFrame decoded;
    std::string receiveError;
    const bool received = rescue::receiveCollectorFrame(
        descriptors[1], 4096U, decoded, receiveError);
    ::close(descriptors[1]);
    sender.join();
    (void)::sigaction(SIGUSR1, &previous, nullptr);

    if (!sent) std::cerr << "interrupted send error: " << sendError << '\n';
    if (!received) std::cerr << "interrupted receive error: " << receiveError << '\n';
    expect(interruptCount > 0, "collector receive was interrupted by a signal");
    expect(sent, "collector response is sent after the interruption");
    expect(received, "collector receive retries EINTR instead of reporting failure");
    expect(decoded.type == original.type && decoded.sequence == original.sequence &&
               decoded.payload == original.payload,
           "collector frame remains intact after an interrupted receive");
}

void testPongJsonContract() {
    const std::string valid =
        "{\"status\":\"ok\",\"protocol\":13,\"snapshot_schema\":13,"
        "\"session_id\":\"01234567-89ab-cdef-0123-456789abcdef\","
        "\"started_unix_ms\":1700000000000,\"process_events\":true,"
        "\"network_events\":true,\"network_kernel\":false}";
    rescue::CollectorPong pong;
    std::string error;
    expect(rescue::collectorPongFromJson(valid, pong, 4096U, error),
           "collector Pong JSON contract parses");
    expect(pong.status == "ok" &&
               pong.protocolVersion == rescue::kCollectorProtocolVersion &&
               pong.snapshotSchemaVersion == rescue::kCollectorSnapshotSchemaVersion &&
               pong.sessionId == "01234567-89ab-cdef-0123-456789abcdef" &&
               pong.startedUnixMs == 1700000000000LL && pong.processEvents &&
               pong.networkEvents && !pong.networkKernel,
           "collector Pong preserves live compatibility/session/telemetry metadata");

    std::string stale = valid;
    const auto schema = stale.find("\"snapshot_schema\":13");
    expect(schema != std::string::npos, "Pong fixture contains schema field");
    if (schema != std::string::npos) {
        stale.replace(schema, std::string("\"snapshot_schema\":13").size(),
                      "\"snapshot_schema\":11");
        rescue::CollectorPong stalePong;
        expect(rescue::collectorPongFromJson(stale, stalePong, 4096U, error) &&
                   stalePong.snapshotSchemaVersion == 11U,
               "Pong parser exposes stale schema metadata for caller rejection");
    }

    std::string reordered = valid;
    reordered.insert(1, "\"extra\":1,");
    expect(!rescue::collectorPongFromJson(reordered, pong, 4096U, error),
           "unknown or reordered Pong fields are rejected");
    expect(!rescue::collectorPongFromJson(valid, pong, 16U, error),
           "Pong byte bound is enforced");
}

void testSnapshotJson() {
    const auto original = sampleSnapshot();
    const std::string json = rescue::collectorSnapshotToJson(original);
    rescue::CollectorSnapshot decoded;
    std::string error;
    const bool parsedSnapshot = rescue::collectorSnapshotFromJson(json, decoded, 1024 * 1024, error);
    if (!parsedSnapshot) std::cerr << "snapshot parse error: " << error << '\n';
    expect(parsedSnapshot, "collector snapshot JSON parses");
    expect(decoded.collectorSequence == original.collectorSequence &&
               decoded.collectorPid == original.collectorPid &&
               decoded.collectorUid == original.collectorUid &&
               decoded.collectorSessionId == original.collectorSessionId &&
               decoded.collectorStartedUnixMs == original.collectorStartedUnixMs &&
               decoded.collectorUptimeMs == original.collectorUptimeMs &&
               decoded.collectorRequestsServed == original.collectorRequestsServed &&
               decoded.collectorResponseFailures == original.collectorResponseFailures &&
               decoded.processEventAvailable == original.processEventAvailable &&
               decoded.processEventSubscribed == original.processEventSubscribed &&
               decoded.processEventSequence == original.processEventSequence &&
               decoded.processEventSubscriptionBootTicks ==
                   original.processEventSubscriptionBootTicks &&
               decoded.processEventDropped == original.processEventDropped &&
               decoded.processEventKernelSequenceGaps == original.processEventKernelSequenceGaps &&
               decoded.processEventSocketDrops == original.processEventSocketDrops &&
               decoded.processEventRingEvictions == original.processEventRingEvictions &&
               decoded.processEventOverruns == original.processEventOverruns &&
               decoded.processEventReceiveBufferBytes == original.processEventReceiveBufferBytes,
           "snapshot and synchronized process-event watermark fields round-trip");
    expect(decoded.processes.size() == 2U && decoded.processes.count(10) == 1U,
           "process map contains expected PID");
    if (decoded.processes.count(10) == 1U) {
        const auto& process = decoded.processes.at(10);
        expect(process.pid == 10 && process.parentPid == 1 && process.uid == 1000 &&
                   process.tracerPid == 0 && process.startTimeTicks == 123456U &&
                   process.name == "test process" && process.exe == "/tmp/test\tname" &&
                   process.commandLine == "/tmp/test name --fixture" &&
                   process.netNamespace == "net:[4026531993]" &&
                   process.cgroup == "/user.slice/test.scope",
               "process fields round-trip through bounded payload");
    }
    expect(decoded.memoryMaps.records.size() == 1U &&
               decoded.memoryMaps.processesConsidered == 2U &&
               decoded.memoryMaps.processesScanned == 2U &&
               decoded.memoryMaps.executableMappings == 1U &&
               decoded.memoryMaps.memfdExecutableMappings == 1U &&
               decoded.memoryMaps.deletedExecutableMappings == 0U &&
               decoded.memoryMaps.writableExecutableMappings == 1U,
           "executable memory-map counters round-trip");
    if (decoded.memoryMaps.records.size() == 1U) {
        const auto& mapping = decoded.memoryMaps.records.front();
        expect(mapping.pid == 10 && mapping.processStartTimeTicks == 123456U &&
                   mapping.startAddress == 0x70000000U && mapping.endAddress == 0x70001000U &&
                   mapping.writable && mapping.executable && mapping.deleted &&
                   mapping.kind == rescue::ExecutableMappingKind::Memfd &&
                   mapping.path == "/memfd:fixture (deleted)",
               "executable memory-map record round-trips and binds process identity");
    }
    expect(decoded.sockets.listeners == original.sockets.listeners &&
               decoded.sockets.remotes == original.sockets.remotes,
           "socket sets round-trip");
    expect(decoded.sockets.records.size() == 1U && decoded.sockets.attributed == 1 &&
               decoded.sockets.unattributed == 0,
           "structured socket attribution round-trips");
    if (decoded.sockets.records.size() == 1U) {
        const auto& socket = decoded.sockets.records.front();
        expect(socket.inode == 12345U && socket.connected && !socket.listening &&
                   socket.owners.size() == 1U && socket.owners.front().pid == 10 &&
                   socket.owners.front().startTimeTicks == 123456U &&
                   socket.owners.front().parentName == "init" &&
                   socket.owners.front().parentExecutable == "/sbin/init" &&
                   socket.owners.front().netNamespace == "net:[4026531993]" &&
                   socket.owners.front().cgroup == "/user.slice/test.scope",
               "network socket owner metadata round-trips");
    }
    expect(decoded.modules == original.modules && decoded.mounts == original.mounts,
           "integrity sets round-trip");
    expect(decoded.criticalHashes == original.criticalHashes &&
               decoded.sysctls == original.sysctls,
           "integrity maps round-trip");
    expect(decoded.persistence.entries == original.persistence.entries &&
               decoded.persistence.packageIntegrity == original.persistence.packageIntegrity &&
               decoded.persistence.surfaceCoverage.size() == original.persistence.surfaceCoverage.size() &&
               decoded.persistence.surfaceCoverageOmitted == original.persistence.surfaceCoverageOmitted &&
               decoded.persistence.scannedEntries == original.persistence.scannedEntries &&
               decoded.persistence.truncatedEntries == original.persistence.truncatedEntries &&
               decoded.persistence.packageMetadataLines == original.persistence.packageMetadataLines &&
               decoded.persistence.packageFilesChecked == original.persistence.packageFilesChecked &&
               decoded.persistence.packageBackend == original.persistence.packageBackend,
           "persistence and package-integrity snapshot round-trips");
    if (decoded.persistence.surfaceCoverage.size() == 2U) {
        expect(decoded.persistence.surfaceCoverage[0].path == "/etc/systemd/system" &&
                   decoded.persistence.surfaceCoverage[0].category == "systemd-system" &&
                   decoded.persistence.surfaceCoverage[0].recursive &&
                   decoded.persistence.surfaceCoverage[0].state ==
                       rescue::PersistenceSurfaceCoverageState::Observed &&
                   decoded.persistence.surfaceCoverage[1].state ==
                       rescue::PersistenceSurfaceCoverageState::Supported,
               "persistence surface coverage records preserve typed state and identity");
    }
    expect(decoded.resourceMeters.schemaVersion == rescue::kResourceMeterInventorySchemaVersion &&
               decoded.resourceMeters.previousSampledUnixMs == 123451790 &&
               decoded.resourceMeters.deltaWindowMs == 5000U &&
               decoded.resourceMeters.deltaWindowReady &&
               decoded.resourceMeters.deltaValuesCompared == 1U &&
               decoded.resourceMeters.records.size() == 1U &&
               decoded.resourceMeters.records.front().deltas.size() == 1U &&
               decoded.resourceMeters.records.front().deltas.front().state ==
                   rescue::ResourceMeterDeltaState::CounterDelta &&
               decoded.resourceMeters.records.front().deltas.front().magnitude == 23U &&
               decoded.resourceMeters.records.front().principalSetId ==
                   "cgroup.principals:/user.slice/test.scope" &&
               decoded.resourceMeters.records.front().scopeDeltaBindingState ==
                   rescue::ResourceMeterScopeDeltaBindingState::StableExact &&
               decoded.resourceMeters.records.front().scopeDeltaBindingPrincipalSetId ==
                   "cgroup.principals:/user.slice/test.scope" &&
               decoded.resourceMeters.records.front().previousPrincipalCount == 1U &&
               decoded.resourceMeters.records.front().currentPrincipalCount == 1U &&
               decoded.resourceMeters.attributionAssessmentComplete &&
               decoded.resourceMeters.principalSets.size() == 1U &&
               decoded.resourceMeters.principalSets.front().state ==
                   rescue::ResourceMeterPrincipalSetState::Exact &&
               decoded.resourceMeters.principalSets.front().principals.size() == 1U &&
               decoded.resourceMeters.principalSets.front().principals.front().pid == 10 &&
               decoded.resourceMeters.principalSets.front().principals.front().startTimeTicks == 123456U,
           "RIVET delta, principal-set and stable scope-delta binding round-trip through live snapshot payload");

    std::string unknown = json;
    unknown.insert(1, "\"unknown\":1,");
    expect(!rescue::collectorSnapshotFromJson(unknown, decoded, 1024 * 1024, error),
           "unknown or reordered JSON fields are rejected");

    std::string wrongSequence = json;
    const std::string needle = "\"collector_sequence\":42";
    const auto position = wrongSequence.find(needle);
    expect(position != std::string::npos, "sequence field exists in fixture");
    if (position != std::string::npos) {
        wrongSequence.replace(position, needle.size(), "\"collector_sequence\":0");
    }
    expect(!rescue::collectorSnapshotFromJson(wrongSequence, decoded, 1024 * 1024, error),
           "zero collector sequence is rejected");

    std::string wrongAttribution = json;
    const std::string attributionNeedle = "\"attributed\":1";
    const auto attributionPosition = wrongAttribution.find(attributionNeedle);
    expect(attributionPosition != std::string::npos, "attribution counter exists in fixture");
    if (attributionPosition != std::string::npos) {
        wrongAttribution.replace(attributionPosition, attributionNeedle.size(),
                                 "\"attributed\":0");
    }
    expect(!rescue::collectorSnapshotFromJson(wrongAttribution, decoded, 1024 * 1024, error),
           "network attribution counter mismatch is rejected");

    std::string wrongMemoryCount = json;
    const std::string memoryNeedle = "\"memory_executable_mappings\":1";
    const auto memoryPosition = wrongMemoryCount.find(memoryNeedle);
    expect(memoryPosition != std::string::npos, "memory mapping counter exists in fixture");
    if (memoryPosition != std::string::npos) {
        wrongMemoryCount.replace(memoryPosition, memoryNeedle.size(),
                                 "\"memory_executable_mappings\":2");
    }
    expect(!rescue::collectorSnapshotFromJson(wrongMemoryCount, decoded, 1024 * 1024, error),
           "memory mapping counter mismatch is rejected");

    std::string wrongMemoryClass = json;
    expect(replaceOne(wrongMemoryClass, "\"memory_memfd_executable\":1",
                      "\"memory_memfd_executable\":0"),
           "memory class counter exists in fixture");
    expect(!rescue::collectorSnapshotFromJson(
               wrongMemoryClass, decoded, 1024 * 1024, error),
           "retained memory-map class exceeding its counter is rejected");

    std::string impossibleMemoryClass = json;
    expect(replaceOne(impossibleMemoryClass,
                      "\"memory_anonymous_executable\":0",
                      "\"memory_anonymous_executable\":1"),
           "anonymous memory class counter exists in fixture");
    expect(!rescue::collectorSnapshotFromJson(
               impossibleMemoryClass, decoded, 1024 * 1024, error),
           "exclusive memory-map classes exceeding total mappings are rejected");

    std::string falseAvailability = json;
    expect(replaceOne(falseAvailability, "\"memory_maps_available\":true",
                      "\"memory_maps_available\":false"),
           "memory availability field exists in fixture");
    expect(!rescue::collectorSnapshotFromJson(
               falseAvailability, decoded, 1024 * 1024, error),
           "unavailable memory-map snapshots cannot contain scan results");

    std::string falseTruncation = json;
    expect(replaceOne(falseTruncation, "\"memory_maps_truncated\":false",
                      "\"memory_maps_truncated\":true"),
           "memory truncation field exists in fixture");
    expect(!rescue::collectorSnapshotFromJson(
               falseTruncation, decoded, 1024 * 1024, error),
           "memory-map truncation requires an explicit coverage reason");

    auto inconsistentClassification = original;
    inconsistentClassification.memoryMaps.records.front().kind =
        rescue::ExecutableMappingKind::File;
    expect(rescue::collectorSnapshotToJson(inconsistentClassification).empty(),
           "outbound memory-map path classification mismatch is rejected");

    auto outOfOrder = original;
    auto earlier = outOfOrder.memoryMaps.records.front();
    earlier.startAddress = 0x60000000U;
    earlier.endAddress = 0x60001000U;
    outOfOrder.memoryMaps.records.push_back(earlier);
    outOfOrder.memoryMaps.executableMappings = 2U;
    outOfOrder.memoryMaps.memfdExecutableMappings = 2U;
    outOfOrder.memoryMaps.deletedExecutableMappings = 0U;
    outOfOrder.memoryMaps.writableExecutableMappings = 2U;
    expect(rescue::collectorSnapshotToJson(outOfOrder).empty(),
           "outbound duplicate or out-of-order memory-map records are rejected");

    expect(!rescue::collectorSnapshotFromJson(json, decoded, 10, error),
           "snapshot byte limit is enforced");
}

void testModeParsing() {
    expect(rescue::collectorModeFromName("auto") == rescue::CollectorMode::Auto,
           "auto collector mode parses");
    expect(rescue::collectorModeFromName("direct") == rescue::CollectorMode::Direct,
           "direct collector mode parses");
    expect(rescue::collectorModeFromName("socket") == rescue::CollectorMode::Socket,
           "socket collector mode parses");
    expect(!rescue::collectorModeFromName("magic"), "unknown collector mode is rejected");
}

} // namespace

int main() {
    testFrames();
    testFragmentedTransport();
    testInterruptedReceiveRetries();
    testPongJsonContract();
    testSnapshotJson();
    testModeParsing();
    if (failures != 0) {
        std::cerr << failures << " collector protocol test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue collector protocol tests passed.\n";
    return EXIT_SUCCESS;
}
