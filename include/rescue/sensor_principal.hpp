#pragma once

#include "rescue/execution_provenance_epoch.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kSensorPrincipalSchemaVersion = 2U;
inline constexpr const char* kSensorPrincipalModel = "sensor-to-principal-continuity-v1";
inline constexpr const char* kPipeWireCapturePrincipalInvariant =
    "pipewire-capture-principal-epoch-v1";
inline constexpr std::uint32_t kPipeWireCapturePrincipalInvariantVersion = 1U;

enum class SensorClass {
    AudioCapture,
    CameraVideo,
    ScreenCapture,
    VideoCaptureUnknown,
    DirectAudioCaptureHandle,
    DirectVideoHandle
};

const char* sensorClassName(SensorClass sensorClass);

enum class MediaGraphObjectState {
    Unknown,
    Suspended,
    Idle,
    Running,
    Error
};

const char* mediaGraphObjectStateName(MediaGraphObjectState state);

enum class MediaGraphLinkState {
    Unknown,
    Paused,
    Active,
    Error
};

const char* mediaGraphLinkStateName(MediaGraphLinkState state);

enum class SensorPrincipalState {
    Coherent,
    PrincipalUnresolved,
    EpochUnavailable,
    Indeterminate
};

const char* sensorPrincipalStateName(SensorPrincipalState state);

enum class SensorPrincipalTransition {
    None,
    SensorEntered,
    SensorPrincipalChanged,
    SensorBecameIndeterminate,
    SensorReestablished,
    SensorEnded
};

const char* sensorPrincipalTransitionName(SensorPrincipalTransition transition);

struct PipeWireClientRecord {
    std::uint32_t objectId{0U};
    std::uint64_t objectSerial{0U};
    int applicationPid{-1};
    int securePid{-1};
    int secureUid{-1};
    std::string securityLabel;
    std::uint64_t pidStartAtDiscovery{0U};
    std::uint64_t pidStartAfterSync{0U};
    std::string applicationName;
    std::string applicationId;
    std::string processBinary;
};

struct PipeWireNodeRecord {
    std::uint32_t objectId{0U};
    std::uint64_t objectSerial{0U};
    std::uint32_t clientId{0U};
    int applicationPid{-1};
    int securePid{-1};
    int secureUid{-1};
    std::string securityLabel;
    std::uint64_t pidStartAtDiscovery{0U};
    std::uint64_t pidStartAfterSync{0U};
    bool infoObserved{false};
    MediaGraphObjectState state{MediaGraphObjectState::Unknown};
    std::string mediaClass;
    std::string mediaRole;
    std::string mediaName;
    std::string nodeName;
    std::string applicationName;
    std::string applicationId;
    std::string processBinary;
    std::string deviceApi;
    std::string deviceFormFactor;
    std::string deviceDescription;
    std::string alsaPath;
    std::string v4l2Path;
    std::string libcameraPath;
};

struct PipeWireLinkRecord {
    std::uint32_t objectId{0U};
    std::uint64_t objectSerial{0U};
    std::uint32_t outputNodeId{0U};
    std::uint32_t inputNodeId{0U};
    bool infoObserved{false};
    MediaGraphLinkState state{MediaGraphLinkState::Unknown};
};

struct PipeWireGraphLimits {
    std::size_t maximumGlobals{8192U};
    std::size_t maximumClients{4096U};
    std::size_t maximumNodes{4096U};
    std::size_t maximumLinks{8192U};
    int timeoutMilliseconds{500};
};

struct PipeWireGraphSnapshot {
    bool backendAvailable{false};
    bool initialSyncComplete{false};
    bool timedOut{false};
    bool boundedOmission{false};
    std::string backendReason;
    std::size_t globalsObserved{0U};
    std::size_t boundedOmitted{0U};
    std::size_t coverageFailures{0U};
    std::map<std::uint32_t, PipeWireClientRecord> clients;
    std::map<std::uint32_t, PipeWireNodeRecord> nodes;
    std::map<std::uint32_t, PipeWireLinkRecord> links;
};

struct DirectSensorHandle {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t inventoryStartTimeTicks{0U};
    bool identityValidated{false};
    std::string identityReason;
    SensorClass sensorClass{SensorClass::DirectAudioCaptureHandle};
    std::string devicePath;
};

struct DirectSensorHandleLimits {
    std::size_t maximumProcesses{4096U};
    std::size_t maximumFdsPerProcess{2048U};
    std::size_t maximumHandles{8192U};
};

struct DirectSensorHandleSnapshot {
    std::size_t processesConsidered{0U};
    std::size_t processFdDirectoriesReadable{0U};
    std::size_t processFdDirectoriesUnreadable{0U};
    std::size_t fdEntriesConsidered{0U};
    std::size_t handlesObserved{0U};
    std::size_t boundedOmitted{0U};
    std::size_t processIdentityUnresolved{0U};
    bool coverageComplete{false};
    std::vector<DirectSensorHandle> handles;
};

struct SensorPrincipalRelation {
    std::string key;
    SensorClass sensorClass{SensorClass::AudioCapture};
    SensorPrincipalState state{SensorPrincipalState::Indeterminate};
    std::uint64_t streamSerial{0U};
    std::uint64_t sourceSerial{0U};
    std::uint64_t linkSerial{0U};
    std::uint32_t streamObjectId{0U};
    std::uint32_t sourceObjectId{0U};
    std::uint32_t linkObjectId{0U};
    int pid{-1};
    int claimedApplicationPid{-1};
    int protocolSecurePid{-1};
    int protocolSecureUid{-1};
    std::string protocolSecurityLabel;
    std::uint64_t startTimeTicks{0U};
    std::uint64_t provenanceEpochId{0U};
    std::uint64_t provenanceEpochRevision{0U};
    std::string processName;
    std::string executable;
    std::string applicationName;
    std::string applicationId;
    std::string mediaClass;
    std::string mediaRole;
    std::string sourceMediaClass;
    std::string sourceDeviceApi;
    std::string sourceDeviceFormFactor;
    std::string sourceDeviceDescription;
    std::string sourceDevicePath;
    MediaGraphObjectState streamState{MediaGraphObjectState::Unknown};
    MediaGraphObjectState sourceState{MediaGraphObjectState::Unknown};
    MediaGraphLinkState linkState{MediaGraphLinkState::Unknown};
    std::string reason;
    std::string graphWitness{"pipewire-native-registry+node+link"};
    std::string principalWitness{"pipewire.sec.pid(protocol-set)+/proc-start-pre-post+exact-process-inventory"};
    std::string epochWitness{"execution-provenance-epoch-v1"};
};

struct SensorPrincipalLimits {
    std::size_t maximumRelations{4096U};
};

struct SensorPrincipalSnapshot {
    std::uint32_t schemaVersion{kSensorPrincipalSchemaVersion};
    std::string model{kSensorPrincipalModel};
    std::string invariant{kPipeWireCapturePrincipalInvariant};
    bool graphAvailable{false};
    bool graphComplete{false};
    bool graphTimedOut{false};
    bool directHandleCoverageComplete{false};
    std::string graphReason;
    std::size_t activeCaptureLinksConsidered{0U};
    std::size_t relationsEvaluated{0U};
    std::size_t coherent{0U};
    std::size_t principalUnresolved{0U};
    std::size_t epochUnavailable{0U};
    std::size_t indeterminate{0U};
    std::size_t directHandlesObserved{0U};
    std::size_t directHandleIdentityUnresolved{0U};
    std::size_t pipeWireCoverageFailures{0U};
    std::size_t relationKeyCollisions{0U};
    std::size_t boundedOmitted{0U};
    std::map<std::string, SensorPrincipalRelation> relations;
    std::vector<DirectSensorHandle> directHandles;
};

struct SensorPrincipalTransitionRecord {
    std::string key;
    SensorPrincipalTransition transition{SensorPrincipalTransition::None};
    SensorPrincipalState previousState{SensorPrincipalState::Indeterminate};
    SensorPrincipalState state{SensorPrincipalState::Indeterminate};
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t previousEpochId{0U};
    std::uint64_t epochId{0U};
    SensorClass sensorClass{SensorClass::AudioCapture};
};

PipeWireGraphSnapshot observePipeWireGraph(const PipeWireGraphLimits& limits = {});

DirectSensorHandleSnapshot scanDirectSensorHandles(
    const std::map<int, ProcessInfo>& processes,
    const std::string& procRoot = "/proc",
    const DirectSensorHandleLimits& limits = {});

SensorPrincipalSnapshot buildSensorPrincipalSnapshot(
    const PipeWireGraphSnapshot& graph,
    const DirectSensorHandleSnapshot& directHandles,
    const std::map<int, ProcessInfo>& processes,
    const ExecutionProvenanceEpochSnapshot& epochs,
    const SensorPrincipalLimits& limits = {});

std::vector<SensorPrincipalTransitionRecord> compareSensorPrincipalSnapshots(
    const SensorPrincipalSnapshot& previous,
    const SensorPrincipalSnapshot& current);

} // namespace rescue
