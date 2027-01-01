#include "rescue/sensor_principal.hpp"

#include "rescue/collectors.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>

namespace rescue {
namespace {

bool isAudioCaptureDevicePath(const std::string& path) {
    if (path.rfind("/dev/snd/pcmC", 0U) != 0U || path.size() < 2U) return false;
    return path.back() == 'c';
}

bool isVideoDevicePath(const std::string& path) {
    if (path.rfind("/dev/video", 0U) != 0U || path.size() <= std::strlen("/dev/video")) {
        return false;
    }
    const std::string suffix = path.substr(std::strlen("/dev/video"));
    return std::all_of(suffix.begin(), suffix.end(), [](char c) {
        return c >= '0' && c <= '9';
    });
}

std::string objectIdentity(std::uint64_t serial, std::uint32_t objectId) {
    return serial != 0U ? std::to_string(serial) : "object-id-" + std::to_string(objectId);
}

std::string relationKey(SensorClass sensorClass, const PipeWireNodeRecord& stream,
                        const PipeWireNodeRecord& source, const PipeWireLinkRecord& link) {
    return std::string(sensorClassName(sensorClass)) + ":stream=" +
        objectIdentity(stream.objectSerial, stream.objectId) + ":source=" +
        objectIdentity(source.objectSerial, source.objectId) + ":link=" +
        objectIdentity(link.objectSerial, link.objectId);
}

std::uint64_t procStartTicks(const std::string& procRoot, int pid) {
    if (pid <= 0) return 0U;
    std::ifstream stat(procRoot + "/" + std::to_string(pid) + "/stat");
    ProcessInfo observed;
    observed.pid = pid;
    return parseProcessStat(stat, observed) ? observed.startTimeTicks : 0U;
}

std::string principalKey(int pid, std::uint64_t startTimeTicks) {
    return std::to_string(pid) + ":" + std::to_string(startTimeTicks);
}

bool isActiveCapturePair(const PipeWireNodeRecord& source,
                         const PipeWireNodeRecord& stream,
                         const PipeWireLinkRecord& link,
                         SensorClass& sensorClass) {
    if (!stream.infoObserved || !source.infoObserved || !link.infoObserved) return false;
    if (stream.state != MediaGraphObjectState::Running ||
        source.state != MediaGraphObjectState::Running ||
        link.state != MediaGraphLinkState::Active) return false;

    if (stream.mediaClass == "Stream/Input/Audio" && source.mediaClass == "Audio/Source") {
        sensorClass = SensorClass::AudioCapture;
        return true;
    }
    if (stream.mediaClass == "Stream/Input/Video" && source.mediaClass == "Video/Source") {
        const bool physicalCamera = source.deviceApi == "v4l2" ||
            source.deviceApi == "libcamera" || !source.v4l2Path.empty() ||
            !source.libcameraPath.empty() || source.mediaRole == "Camera" ||
            source.deviceFormFactor == "webcam" || source.deviceFormFactor == "camera";
        if (physicalCamera) {
            sensorClass = SensorClass::CameraVideo;
        } else if (source.mediaRole == "Screen" || stream.mediaRole == "Screen") {
            sensorClass = SensorClass::ScreenCapture;
        } else {
            sensorClass = SensorClass::VideoCaptureUnknown;
        }
        return true;
    }
    return false;
}

void countRelation(SensorPrincipalSnapshot& snapshot, SensorPrincipalState state) {
    switch (state) {
        case SensorPrincipalState::Coherent: ++snapshot.coherent; break;
        case SensorPrincipalState::PrincipalUnresolved: ++snapshot.principalUnresolved; break;
        case SensorPrincipalState::EpochUnavailable: ++snapshot.epochUnavailable; break;
        case SensorPrincipalState::Indeterminate: ++snapshot.indeterminate; break;
    }
}

std::string sourcePath(const PipeWireNodeRecord& source) {
    if (!source.alsaPath.empty()) return source.alsaPath;
    if (!source.v4l2Path.empty()) return source.v4l2Path;
    if (!source.libcameraPath.empty()) return source.libcameraPath;
    return {};
}

} // namespace

const char* sensorClassName(SensorClass sensorClass) {
    switch (sensorClass) {
        case SensorClass::AudioCapture: return "audio-capture";
        case SensorClass::CameraVideo: return "camera-video";
        case SensorClass::ScreenCapture: return "screen-capture";
        case SensorClass::VideoCaptureUnknown: return "video-capture-unknown";
        case SensorClass::DirectAudioCaptureHandle: return "direct-audio-capture-handle";
        case SensorClass::DirectVideoHandle: return "direct-video-handle";
    }
    return "unknown";
}

const char* mediaGraphObjectStateName(MediaGraphObjectState state) {
    switch (state) {
        case MediaGraphObjectState::Unknown: return "unknown";
        case MediaGraphObjectState::Suspended: return "suspended";
        case MediaGraphObjectState::Idle: return "idle";
        case MediaGraphObjectState::Running: return "running";
        case MediaGraphObjectState::Error: return "error";
    }
    return "unknown";
}

const char* mediaGraphLinkStateName(MediaGraphLinkState state) {
    switch (state) {
        case MediaGraphLinkState::Unknown: return "unknown";
        case MediaGraphLinkState::Paused: return "paused";
        case MediaGraphLinkState::Active: return "active";
        case MediaGraphLinkState::Error: return "error";
    }
    return "unknown";
}

const char* sensorPrincipalStateName(SensorPrincipalState state) {
    switch (state) {
        case SensorPrincipalState::Coherent: return "coherent";
        case SensorPrincipalState::PrincipalUnresolved: return "principal-unresolved";
        case SensorPrincipalState::EpochUnavailable: return "epoch-unavailable";
        case SensorPrincipalState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* sensorPrincipalTransitionName(SensorPrincipalTransition transition) {
    switch (transition) {
        case SensorPrincipalTransition::None: return "none";
        case SensorPrincipalTransition::SensorEntered: return "sensor-entered";
        case SensorPrincipalTransition::SensorPrincipalChanged: return "sensor-principal-changed";
        case SensorPrincipalTransition::SensorBecameIndeterminate:
            return "sensor-became-indeterminate";
        case SensorPrincipalTransition::SensorReestablished: return "sensor-reestablished";
        case SensorPrincipalTransition::SensorEnded: return "sensor-ended";
    }
    return "none";
}

DirectSensorHandleSnapshot scanDirectSensorHandles(
    const std::map<int, ProcessInfo>& processes,
    const std::string& procRoot,
    const DirectSensorHandleLimits& limits) {
    DirectSensorHandleSnapshot snapshot;
    bool complete = true;
    for (const auto& [pid, process] : processes) {
        if (snapshot.processesConsidered >= limits.maximumProcesses) {
            ++snapshot.boundedOmitted;
            complete = false;
            break;
        }
        ++snapshot.processesConsidered;
        const std::uint64_t startBefore = procStartTicks(procRoot, pid);
        const bool generationMatchedBefore = startBefore != 0U &&
            process.startTimeTicks != 0U && startBefore == process.startTimeTicks;
        const std::size_t firstHandle = snapshot.handles.size();
        const std::string fdDirectory = procRoot + "/" + std::to_string(pid) + "/fd";
        DIR* directory = ::opendir(fdDirectory.c_str());
        if (directory == nullptr) {
            ++snapshot.processFdDirectoriesUnreadable;
            complete = false;
            continue;
        }
        ++snapshot.processFdDirectoriesReadable;
        std::size_t fdCount = 0U;
        while (dirent* entry = ::readdir(directory)) {
            if (entry->d_name[0] == '.') continue;
            if (fdCount >= limits.maximumFdsPerProcess) {
                ++snapshot.boundedOmitted;
                complete = false;
                break;
            }
            ++fdCount;
            ++snapshot.fdEntriesConsidered;
            const std::string target = readLink(fdDirectory + "/" + entry->d_name);
            SensorClass sensorClass = SensorClass::DirectAudioCaptureHandle;
            bool sensor = false;
            if (isAudioCaptureDevicePath(target)) {
                sensorClass = SensorClass::DirectAudioCaptureHandle;
                sensor = true;
            } else if (isVideoDevicePath(target)) {
                sensorClass = SensorClass::DirectVideoHandle;
                sensor = true;
            }
            if (!sensor) continue;
            if (snapshot.handles.size() >= limits.maximumHandles) {
                ++snapshot.boundedOmitted;
                complete = false;
                continue;
            }
            DirectSensorHandle handle;
            handle.pid = pid;
            handle.inventoryStartTimeTicks = process.startTimeTicks;
            handle.sensorClass = sensorClass;
            handle.devicePath = target;
            snapshot.handles.push_back(std::move(handle));
        }
        ::closedir(directory);
        const std::uint64_t startAfter = procStartTicks(procRoot, pid);
        const bool generationStable = generationMatchedBefore && startAfter == startBefore;
        if (!generationStable) {
            ++snapshot.processIdentityUnresolved;
            complete = false;
        }
        for (std::size_t index = firstHandle; index < snapshot.handles.size(); ++index) {
            DirectSensorHandle& handle = snapshot.handles[index];
            handle.identityValidated = generationStable;
            handle.startTimeTicks = generationStable ? startAfter : 0U;
            handle.identityReason = generationStable
                ? "PID generation matched inventory before and after /proc/<pid>/fd enumeration"
                : "PID generation could not be matched to inventory before and after descriptor enumeration; exact identity and provenance epoch are withheld";
        }
    }
    snapshot.handlesObserved = snapshot.handles.size();
    snapshot.coverageComplete = complete && snapshot.processFdDirectoriesUnreadable == 0U &&
        snapshot.processIdentityUnresolved == 0U && snapshot.boundedOmitted == 0U &&
        snapshot.processesConsidered == processes.size();
    return snapshot;
}

SensorPrincipalSnapshot buildSensorPrincipalSnapshot(
    const PipeWireGraphSnapshot& graph,
    const DirectSensorHandleSnapshot& directHandles,
    const std::map<int, ProcessInfo>& processes,
    const ExecutionProvenanceEpochSnapshot& epochs,
    const SensorPrincipalLimits& limits) {
    SensorPrincipalSnapshot snapshot;
    snapshot.graphAvailable = graph.backendAvailable;
    snapshot.graphComplete = graph.backendAvailable && graph.initialSyncComplete &&
        !graph.timedOut && !graph.boundedOmission && graph.coverageFailures == 0U;
    snapshot.graphTimedOut = graph.timedOut;
    snapshot.graphReason = graph.backendReason;
    snapshot.directHandleCoverageComplete = directHandles.coverageComplete;
    snapshot.directHandles = directHandles.handles;
    snapshot.directHandlesObserved = directHandles.handlesObserved;
    snapshot.directHandleIdentityUnresolved = directHandles.processIdentityUnresolved;
    snapshot.pipeWireCoverageFailures = graph.coverageFailures;
    snapshot.boundedOmitted = graph.boundedOmitted + directHandles.boundedOmitted;

    if (!snapshot.graphComplete) return snapshot;

    for (const auto& [linkId, link] : graph.links) {
        (void)linkId;
        const auto sourceIt = graph.nodes.find(link.outputNodeId);
        const auto streamIt = graph.nodes.find(link.inputNodeId);
        if (sourceIt == graph.nodes.end() || streamIt == graph.nodes.end()) continue;
        SensorClass sensorClass = SensorClass::AudioCapture;
        if (!isActiveCapturePair(sourceIt->second, streamIt->second, link, sensorClass)) continue;
        ++snapshot.activeCaptureLinksConsidered;
        if (snapshot.relations.size() >= limits.maximumRelations) {
            ++snapshot.boundedOmitted;
            continue;
        }

        const PipeWireNodeRecord& source = sourceIt->second;
        const PipeWireNodeRecord& stream = streamIt->second;
        SensorPrincipalRelation relation;
        relation.sensorClass = sensorClass;
        relation.streamSerial = stream.objectSerial;
        relation.sourceSerial = source.objectSerial;
        relation.linkSerial = link.objectSerial;
        relation.streamObjectId = stream.objectId;
        relation.sourceObjectId = source.objectId;
        relation.linkObjectId = link.objectId;
        relation.mediaClass = stream.mediaClass;
        relation.mediaRole = stream.mediaRole;
        relation.sourceMediaClass = source.mediaClass;
        relation.sourceDeviceApi = source.deviceApi;
        relation.sourceDeviceFormFactor = source.deviceFormFactor;
        relation.sourceDeviceDescription = source.deviceDescription;
        relation.sourceDevicePath = sourcePath(source);
        relation.streamState = stream.state;
        relation.sourceState = source.state;
        relation.linkState = link.state;
        relation.applicationName = stream.applicationName;
        relation.applicationId = stream.applicationId;
        relation.claimedApplicationPid = stream.applicationPid;
        relation.protocolSecurePid = stream.securePid;
        relation.protocolSecureUid = stream.secureUid;
        relation.protocolSecurityLabel = stream.securityLabel;
        relation.key = relationKey(sensorClass, stream, source, link);

        if (stream.objectSerial == 0U || source.objectSerial == 0U || link.objectSerial == 0U) {
            relation.state = SensorPrincipalState::Indeterminate;
            relation.reason = "active capture graph lacks one or more stable PipeWire object.serial identities";
        } else if (stream.securePid <= 0) {
            relation.state = SensorPrincipalState::PrincipalUnresolved;
            relation.reason = "active PipeWire capture stream lacks protocol-set pipewire.sec.pid; application.process.id is context only and is not accepted as an exact principal witness";
        } else if (stream.applicationPid > 0 && stream.applicationPid != stream.securePid) {
            relation.state = SensorPrincipalState::PrincipalUnresolved;
            relation.reason = "PipeWire protocol PID and application.process.id disagree (for example through a compatibility proxy); RESCUE refuses to guess the requesting exact principal";
        } else if (stream.pidStartAtDiscovery == 0U || stream.pidStartAfterSync == 0U ||
                   stream.pidStartAtDiscovery != stream.pidStartAfterSync) {
            relation.state = SensorPrincipalState::PrincipalUnresolved;
            relation.reason = "PipeWire protocol PID is present but its /proc start-time is missing or changed across graph synchronization";
        } else {
            relation.pid = stream.securePid;
            relation.startTimeTicks = stream.pidStartAfterSync;
            const auto process = processes.find(relation.pid);
            if (process == processes.end() || process->second.startTimeTicks == 0U ||
                process->second.startTimeTicks != relation.startTimeTicks) {
                relation.state = SensorPrincipalState::PrincipalUnresolved;
                relation.reason = "PipeWire client PID/start identity does not reconcile with the exact process inventory";
            } else {
                relation.processName = process->second.name;
                relation.executable = process->second.exe;
                const auto epoch = epochs.relations.find(principalKey(
                    relation.pid, relation.startTimeTicks));
                if (epoch == epochs.relations.end() || epoch->second.epochId == 0U) {
                    relation.state = SensorPrincipalState::EpochUnavailable;
                    relation.reason = "exact process identity is resolved but has no current Execution Provenance Epoch binding";
                } else {
                    relation.provenanceEpochId = epoch->second.epochId;
                    relation.provenanceEpochRevision = epoch->second.revision;
                    relation.state = SensorPrincipalState::Coherent;
                    relation.reason =
                        "active PipeWire capture graph is bound through protocol-set pipewire.sec.pid to a stable exact process identity and its current provenance epoch; application metadata remains context only and this is observation, not authorization or proof that media frames were consumed";
                }
            }
        }
        ++snapshot.relationsEvaluated;
        countRelation(snapshot, relation.state);
        const auto inserted = snapshot.relations.emplace(relation.key, std::move(relation));
        if (!inserted.second) {
            ++snapshot.relationKeyCollisions;
            snapshot.graphComplete = false;
            snapshot.graphReason = "PipeWire graph relation-key collision detected after serial/object-ID disambiguation; coverage is incomplete";
            snapshot.relations.clear();
            snapshot.coherent = 0U;
            snapshot.principalUnresolved = 0U;
            snapshot.epochUnavailable = 0U;
            snapshot.indeterminate = 0U;
            break;
        }
    }
    return snapshot;
}

std::vector<SensorPrincipalTransitionRecord> compareSensorPrincipalSnapshots(
    const SensorPrincipalSnapshot& previous,
    const SensorPrincipalSnapshot& current) {
    std::vector<SensorPrincipalTransitionRecord> transitions;

    for (const auto& [key, relation] : current.relations) {
        const auto old = previous.relations.find(key);
        SensorPrincipalTransitionRecord record;
        record.key = key;
        record.pid = relation.pid;
        record.startTimeTicks = relation.startTimeTicks;
        record.epochId = relation.provenanceEpochId;
        record.sensorClass = relation.sensorClass;
        if (old == previous.relations.end()) {
            record.transition = SensorPrincipalTransition::SensorEntered;
            record.state = relation.state;
            transitions.push_back(std::move(record));
            continue;
        }
        record.previousState = old->second.state;
        record.previousEpochId = old->second.provenanceEpochId;
        record.state = relation.state;
        if (old->second.pid != relation.pid ||
            old->second.startTimeTicks != relation.startTimeTicks ||
            old->second.provenanceEpochId != relation.provenanceEpochId) {
            record.transition = SensorPrincipalTransition::SensorPrincipalChanged;
        } else if (old->second.state != SensorPrincipalState::Indeterminate &&
                   relation.state == SensorPrincipalState::Indeterminate) {
            record.transition = SensorPrincipalTransition::SensorBecameIndeterminate;
        } else if (old->second.state != SensorPrincipalState::Coherent &&
                   relation.state == SensorPrincipalState::Coherent) {
            record.transition = SensorPrincipalTransition::SensorReestablished;
        }
        if (record.transition != SensorPrincipalTransition::None) {
            transitions.push_back(std::move(record));
        }
    }
    if (current.graphComplete) {
        for (const auto& [key, relation] : previous.relations) {
            if (current.relations.find(key) != current.relations.end()) continue;
            SensorPrincipalTransitionRecord record;
            record.key = key;
            record.transition = SensorPrincipalTransition::SensorEnded;
            record.previousState = relation.state;
            record.state = relation.state;
            record.pid = relation.pid;
            record.startTimeTicks = relation.startTimeTicks;
            record.previousEpochId = relation.provenanceEpochId;
            record.sensorClass = relation.sensorClass;
            transitions.push_back(std::move(record));
        }
    }
    return transitions;
}

} // namespace rescue
