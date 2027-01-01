#include "rescue/sensor_principal.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <unistd.h>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

rescue::ProcessInfo process(int pid, std::uint64_t start) {
    rescue::ProcessInfo p;
    p.pid = pid;
    p.startTimeTicks = start;
    p.uid = 1000;
    p.name = "fixture";
    p.exe = "/usr/bin/fixture";
    return p;
}


void writeProcStat(const std::filesystem::path& root, int pid, std::uint64_t start) {
    std::ofstream out(root / std::to_string(pid) / "stat");
    out << pid << " (fixture) S";
    for (int field = 4; field <= 21; ++field) out << " 0";
    out << ' ' << start << "\n";
}

rescue::ExecutionProvenanceEpochRecord epoch(int pid, std::uint64_t start,
                                              std::uint64_t id) {
    rescue::ExecutionProvenanceEpochRecord record;
    record.epochId = id;
    record.revision = 1U;
    record.candidate.key = std::to_string(pid) + ":" + std::to_string(start);
    record.candidate.pid = pid;
    record.candidate.startTimeTicks = start;
    record.candidate.state = rescue::ExecutionProvenanceEpochState::Bound;
    record.candidate.condition = rescue::ExecutionProvenanceCondition::Coherent;
    return record;
}

rescue::PipeWireGraphSnapshot graphFixture() {
    using namespace rescue;
    PipeWireGraphSnapshot graph;
    graph.backendAvailable = true;
    graph.initialSyncComplete = true;
    graph.backendReason = "fixture complete";

    PipeWireNodeRecord audioSource;
    audioSource.objectId = 10U;
    audioSource.objectSerial = 10010U;
    audioSource.infoObserved = true;
    audioSource.state = MediaGraphObjectState::Running;
    audioSource.mediaClass = "Audio/Source";
    audioSource.mediaRole = "Communication";
    audioSource.deviceApi = "alsa";
    audioSource.deviceFormFactor = "internal";
    audioSource.deviceDescription = "Built-in Audio";
    audioSource.alsaPath = "hw:0";
    graph.nodes.emplace(audioSource.objectId, audioSource);

    PipeWireNodeRecord audioStream;
    audioStream.objectId = 11U;
    audioStream.objectSerial = 10011U;
    audioStream.infoObserved = true;
    audioStream.state = MediaGraphObjectState::Running;
    audioStream.mediaClass = "Stream/Input/Audio";
    audioStream.mediaRole = "Communication";
    audioStream.applicationPid = 4242;
    audioStream.securePid = 4242;
    audioStream.secureUid = 1000;
    audioStream.pidStartAtDiscovery = 9001U;
    audioStream.pidStartAfterSync = 9001U;
    audioStream.applicationName = "Fixture Chat";
    graph.nodes.emplace(audioStream.objectId, audioStream);

    PipeWireLinkRecord audioLink;
    audioLink.objectId = 12U;
    audioLink.objectSerial = 10012U;
    audioLink.outputNodeId = 10U;
    audioLink.inputNodeId = 11U;
    audioLink.infoObserved = true;
    audioLink.state = MediaGraphLinkState::Active;
    graph.links.emplace(audioLink.objectId, audioLink);

    PipeWireNodeRecord cameraSource;
    cameraSource.objectId = 20U;
    cameraSource.objectSerial = 10020U;
    cameraSource.infoObserved = true;
    cameraSource.state = MediaGraphObjectState::Running;
    cameraSource.mediaClass = "Video/Source";
    cameraSource.mediaRole = "Camera";
    cameraSource.deviceApi = "v4l2";
    cameraSource.deviceFormFactor = "webcam";
    cameraSource.v4l2Path = "/dev/video0";
    graph.nodes.emplace(cameraSource.objectId, cameraSource);

    PipeWireNodeRecord cameraStream;
    cameraStream.objectId = 21U;
    cameraStream.objectSerial = 10021U;
    cameraStream.infoObserved = true;
    cameraStream.state = MediaGraphObjectState::Running;
    cameraStream.mediaClass = "Stream/Input/Video";
    cameraStream.mediaRole = "Camera";
    cameraStream.applicationPid = 4242;
    cameraStream.securePid = 4242;
    cameraStream.secureUid = 1000;
    cameraStream.pidStartAtDiscovery = 9001U;
    cameraStream.pidStartAfterSync = 9001U;
    graph.nodes.emplace(cameraStream.objectId, cameraStream);

    PipeWireLinkRecord cameraLink;
    cameraLink.objectId = 22U;
    cameraLink.objectSerial = 10022U;
    cameraLink.outputNodeId = 20U;
    cameraLink.inputNodeId = 21U;
    cameraLink.infoObserved = true;
    cameraLink.state = MediaGraphLinkState::Active;
    graph.links.emplace(cameraLink.objectId, cameraLink);
    return graph;
}

} // namespace

int main() {
    using namespace rescue;
    std::map<int, ProcessInfo> processes{{4242, process(4242, 9001U)}};
    ExecutionProvenanceEpochSnapshot epochs;
    epochs.relations.emplace("4242:9001", epoch(4242, 9001U, 7U));
    DirectSensorHandleSnapshot direct;
    direct.coverageComplete = true;

    PipeWireGraphSnapshot graph = graphFixture();
    auto snapshot = buildSensorPrincipalSnapshot(graph, direct, processes, epochs);
    require(snapshot.graphComplete, "complete PipeWire fixture should be graph-complete");
    require(snapshot.relationsEvaluated == 2U && snapshot.coherent == 2U,
            "active audio and camera links should bind two coherent relations");
    bool audio = false;
    bool camera = false;
    for (const auto& [key, relation] : snapshot.relations) {
        (void)key;
        require(relation.pid == 4242 && relation.startTimeTicks == 9001U,
                "sensor relation must bind exact process identity");
        require(relation.provenanceEpochId == 7U,
                "sensor relation must bind current provenance epoch");
        if (relation.sensorClass == SensorClass::AudioCapture) audio = true;
        if (relation.sensorClass == SensorClass::CameraVideo) camera = true;
    }
    require(audio && camera, "fixture should classify audio capture and physical camera video");

    auto entered = compareSensorPrincipalSnapshots(SensorPrincipalSnapshot{}, snapshot);
    require(entered.size() == 2U,
            "first complete active relations should emit bounded sensor-entered transitions");

    PipeWireGraphSnapshot bindFailure = graphFixture();
    bindFailure.coverageFailures = 1U;
    bindFailure.backendReason = "fixture node id=11 bind failed";
    auto failedCoverage = buildSensorPrincipalSnapshot(bindFailure, direct, processes, epochs);
    require(!failedCoverage.graphComplete && failedCoverage.relations.empty() &&
                failedCoverage.pipeWireCoverageFailures == 1U,
            "PipeWire bind/listener failure must force fail-closed graph coverage");

    PipeWireGraphSnapshot missingSerials = graphFixture();
    missingSerials.nodes.at(10U).objectSerial = 0U;
    missingSerials.nodes.at(11U).objectSerial = 0U;
    missingSerials.links.at(12U).objectSerial = 0U;
    PipeWireNodeRecord secondSource = missingSerials.nodes.at(10U);
    secondSource.objectId = 30U;
    PipeWireNodeRecord secondStream = missingSerials.nodes.at(11U);
    secondStream.objectId = 31U;
    PipeWireLinkRecord secondLink = missingSerials.links.at(12U);
    secondLink.objectId = 32U;
    secondLink.outputNodeId = 30U;
    secondLink.inputNodeId = 31U;
    missingSerials.nodes.emplace(30U, secondSource);
    missingSerials.nodes.emplace(31U, secondStream);
    missingSerials.links.emplace(32U, secondLink);
    auto zeroSerial = buildSensorPrincipalSnapshot(missingSerials, direct, processes, epochs);
    require(zeroSerial.graphComplete && zeroSerial.activeCaptureLinksConsidered == 3U &&
                zeroSerial.relationsEvaluated == 3U && zeroSerial.indeterminate == 2U &&
                zeroSerial.relations.size() == 3U && zeroSerial.relationKeyCollisions == 0U,
            "missing PipeWire serials must retain distinct object-ID-disambiguated relations");
    require(zeroSerial.relations.find(
                "audio-capture:stream=object-id-11:source=object-id-10:link=object-id-12") !=
                zeroSerial.relations.end() &&
            zeroSerial.relations.find(
                "audio-capture:stream=object-id-31:source=object-id-30:link=object-id-32") !=
                zeroSerial.relations.end(),
            "zero-serial relation keys must fall back to registry object IDs");

    SensorPrincipalSnapshot blind = snapshot;
    blind.graphComplete = false;
    blind.graphReason = "fixture blind interval";
    blind.coherent = 0U;
    blind.indeterminate = blind.relations.size();
    for (auto& [key, relation] : blind.relations) {
        (void)key;
        relation.state = SensorPrincipalState::Indeterminate;
        relation.reason = "graph blind interval";
    }
    auto becameBlind = compareSensorPrincipalSnapshots(snapshot, blind);
    require(becameBlind.size() == 2U,
            "coverage loss should make retained active sensor relations indeterminate once");
    for (const auto& transition : becameBlind) {
        require(transition.transition == SensorPrincipalTransition::SensorBecameIndeterminate,
                "coverage loss transition must be sensor-became-indeterminate, not sensor-ended");
    }
    auto recovered = compareSensorPrincipalSnapshots(blind, snapshot);
    require(recovered.size() == 2U,
            "complete graph recovery should re-establish retained sensor relations");
    for (const auto& transition : recovered) {
        require(transition.transition == SensorPrincipalTransition::SensorReestablished,
                "graph recovery must explicitly re-establish prior indeterminate relations");
    }

    PipeWireGraphSnapshot pidRace = graphFixture();
    pidRace.nodes.at(11U).pidStartAfterSync = 9002U;
    auto unresolved = buildSensorPrincipalSnapshot(pidRace, direct, processes, epochs);
    bool sawUnresolved = false;
    for (const auto& [key, relation] : unresolved.relations) {
        (void)key;
        if (relation.sensorClass == SensorClass::AudioCapture) {
            sawUnresolved = relation.state == SensorPrincipalState::PrincipalUnresolved;
        }
    }
    require(sawUnresolved, "PID reuse/race must fail closed as principal-unresolved");

    PipeWireGraphSnapshot proxyGraph = graphFixture();
    proxyGraph.nodes.at(11U).securePid = 9000;
    proxyGraph.nodes.at(11U).pidStartAtDiscovery = 123U;
    proxyGraph.nodes.at(11U).pidStartAfterSync = 123U;
    auto proxy = buildSensorPrincipalSnapshot(proxyGraph, direct, processes, epochs);
    const auto proxyAudio = proxy.relations.find(
        "audio-capture:stream=10011:source=10010:link=10012");
    require(proxyAudio != proxy.relations.end() &&
                proxyAudio->second.state == SensorPrincipalState::PrincipalUnresolved,
            "protocol PID/application PID mismatch is not guessed through a compatibility proxy");
    if (proxyAudio != proxy.relations.end()) {
        require(proxyAudio->second.protocolSecurePid == 9000 &&
                    proxyAudio->second.claimedApplicationPid == 4242,
                "proxy mismatch preserves secure and claimed application PID separately");
    }

    ExecutionProvenanceEpochSnapshot noEpoch;
    auto missingEpoch = buildSensorPrincipalSnapshot(graph, direct, processes, noEpoch);
    require(missingEpoch.epochUnavailable == 2U,
            "resolved sensor principal without epoch must remain epoch-unavailable");

    auto epochChanged = epochs;
    epochChanged.relations.at("4242:9001").epochId = 8U;
    epochChanged.relations.at("4242:9001").revision = 2U;
    auto rebound = buildSensorPrincipalSnapshot(graph, direct, processes, epochChanged);
    auto changed = compareSensorPrincipalSnapshots(snapshot, rebound);
    require(changed.size() == 2U,
            "epoch rotation while capture remains active must emit principal-change transitions");
    for (const auto& transition : changed) {
        require(transition.transition == SensorPrincipalTransition::SensorPrincipalChanged &&
                    transition.previousEpochId == 7U && transition.epochId == 8U,
                "active sensor relation must follow the fresh epoch and never keep stale binding");
    }

    PipeWireGraphSnapshot noActive = graphFixture();
    noActive.links.at(12U).state = MediaGraphLinkState::Paused;
    noActive.links.at(22U).state = MediaGraphLinkState::Paused;
    auto endedSnapshot = buildSensorPrincipalSnapshot(noActive, direct, processes, epochChanged);
    auto ended = compareSensorPrincipalSnapshots(rebound, endedSnapshot);
    require(ended.size() == 2U,
            "capture relations should end when active graph links become paused");
    for (const auto& transition : ended) {
        require(transition.transition == SensorPrincipalTransition::SensorEnded,
                "paused link should produce sensor-ended, not a causal claim");
    }

    const std::filesystem::path root = std::filesystem::temp_directory_path() /
        ("rescue-sensor-principal-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root / "4242" / "fd");
    writeProcStat(root, 4242, 9001U);
    std::filesystem::create_symlink("/dev/snd/pcmC0D0c", root / "4242" / "fd" / "5");
    std::filesystem::create_symlink("/dev/video2", root / "4242" / "fd" / "6");
    std::filesystem::create_symlink("/tmp/not-a-sensor", root / "4242" / "fd" / "7");
    auto handles = scanDirectSensorHandles(processes, root.string());
    require(handles.handlesObserved == 2U && handles.coverageComplete,
            "direct handle scan should retain ALSA capture + V4L2 handles and ignore others");
    bool directAudio = false;
    bool directVideo = false;
    for (const auto& handle : handles.handles) {
        require(handle.identityValidated && handle.startTimeTicks == 9001U,
                "stable direct-handle scan must validate PID generation before epoch use");
        directAudio = directAudio ||
            handle.sensorClass == SensorClass::DirectAudioCaptureHandle;
        directVideo = directVideo || handle.sensorClass == SensorClass::DirectVideoHandle;
    }
    require(directAudio && directVideo,
            "direct handle classes should remain distinct from PipeWire graph activity");

    writeProcStat(root, 4242, 9999U);
    auto reusedPidHandles = scanDirectSensorHandles(processes, root.string());
    require(!reusedPidHandles.coverageComplete && reusedPidHandles.processIdentityUnresolved == 1U &&
                reusedPidHandles.handlesObserved == 2U,
            "PID-generation mismatch must make direct-handle coverage incomplete without dropping context");
    for (const auto& handle : reusedPidHandles.handles) {
        require(!handle.identityValidated && handle.startTimeTicks == 0U &&
                    handle.inventoryStartTimeTicks == 9001U,
                "PID-generation mismatch must withhold exact identity and stale epoch key");
    }
    std::filesystem::remove_all(root);

    graph.timedOut = true;
    graph.initialSyncComplete = false;
    auto incomplete = buildSensorPrincipalSnapshot(graph, direct, processes, epochs);
    require(!incomplete.graphComplete && incomplete.relations.empty(),
            "incomplete graph snapshot must not manufacture active sensor relations");

    std::cout << "All Rescue sensor-to-principal continuity tests passed.\n";
    return 0;
}
