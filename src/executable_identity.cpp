#include "rescue/executable_identity.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <iomanip>
#include <set>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <sys/sysmacros.h>

namespace rescue {
namespace {

constexpr std::string_view kDeletedSuffix{" (deleted)"};

std::string normalizedExecutablePath(const std::string& value) {
    if (value.size() >= kDeletedSuffix.size() &&
        std::string_view(value).substr(value.size() - kDeletedSuffix.size()) ==
            kDeletedSuffix) {
        return value.substr(0U, value.size() - kDeletedSuffix.size());
    }
    return value;
}

bool parseHex(std::string_view value, std::uint64_t& result) {
    if (value.empty()) return false;
    result = 0U;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result, 16);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size();
}

bool mappingObjectIdentity(const ExecutableMapping& mapping,
                           FileObjectIdentity& identity) {
    const auto separator = mapping.device.find(':');
    if (separator == std::string::npos || separator == 0U ||
        separator + 1U >= mapping.device.size() ||
        mapping.device.find(':', separator + 1U) != std::string::npos ||
        mapping.inode == 0U) {
        return false;
    }
    std::uint64_t majorValue = 0U;
    std::uint64_t minorValue = 0U;
    if (!parseHex(std::string_view(mapping.device).substr(0U, separator), majorValue) ||
        !parseHex(std::string_view(mapping.device).substr(separator + 1U), minorValue)) {
        return false;
    }
    identity.deviceMajor = majorValue;
    identity.deviceMinor = minorValue;
    identity.inode = mapping.inode;
    return true;
}

enum class PathStatState { Observed, Missing, Unavailable };

PathStatState statPath(const std::string& path, FileObjectIdentity& identity) {
    struct stat status {};
    if (::stat(path.c_str(), &status) == 0) {
        identity.deviceMajor = static_cast<std::uint64_t>(::major(status.st_dev));
        identity.deviceMinor = static_cast<std::uint64_t>(::minor(status.st_dev));
        identity.inode = static_cast<std::uint64_t>(status.st_ino);
        return PathStatState::Observed;
    }
    if (errno == ENOENT || errno == ENOTDIR) return PathStatState::Missing;
    return PathStatState::Unavailable;
}

struct IdentityLess {
    bool operator()(const FileObjectIdentity& left,
                    const FileObjectIdentity& right) const {
        if (left.deviceMajor != right.deviceMajor) return left.deviceMajor < right.deviceMajor;
        if (left.deviceMinor != right.deviceMinor) return left.deviceMinor < right.deviceMinor;
        return left.inode < right.inode;
    }
};

void countState(ExecutableIdentitySnapshot& snapshot, ExecutableIdentityState state) {
    switch (state) {
        case ExecutableIdentityState::Coherent: ++snapshot.coherent; break;
        case ExecutableIdentityState::PathReplaced: ++snapshot.pathReplaced; break;
        case ExecutableIdentityState::PathMissing: ++snapshot.pathMissing; break;
        case ExecutableIdentityState::MappingConflict: ++snapshot.mappingConflict; break;
        case ExecutableIdentityState::Indeterminate: ++snapshot.indeterminate; break;
    }
}

ExecutableIdentityWitness evaluateProcess(const ProcessInfo& process,
                                          const MemoryMapSnapshot& memoryMaps) {
    ExecutableIdentityWitness result;
    result.pid = process.pid;
    result.startTimeTicks = process.startTimeTicks;
    result.processName = process.name;
    result.executablePath = process.exe;

    if (process.pid <= 0 || process.startTimeTicks == 0U) {
        result.reason = "exact PID/start-time identity is unavailable";
        return result;
    }
    const std::string normalized = normalizedExecutablePath(process.exe);
    if (normalized.empty() || normalized.front() != '/') {
        result.reason = "collector /proc/<pid>/exe target is unavailable or non-filesystem";
        return result;
    }
    if (!memoryMaps.available) {
        result.reason = "executable mapping view is unavailable";
        return result;
    }

    std::set<FileObjectIdentity, IdentityLess> mappingObjects;
    const ExecutableMapping* representative = nullptr;
    for (const auto& mapping : memoryMaps.records) {
        if (mapping.pid != process.pid ||
            mapping.processStartTimeTicks != process.startTimeTicks ||
            !mapping.executable || mapping.inode == 0U ||
            normalizedExecutablePath(mapping.path) != normalized) {
            continue;
        }
        FileObjectIdentity object;
        if (!mappingObjectIdentity(mapping, object)) continue;
        mappingObjects.insert(object);
        if (!representative || mapping.fileOffset < representative->fileOffset ||
            (mapping.fileOffset == representative->fileOffset &&
             mapping.startAddress < representative->startAddress)) {
            representative = &mapping;
        }
    }

    if (mappingObjects.empty() || !representative) {
        result.reason = memoryMaps.truncated
            ? "matching executable mapping was not retained under bounded/truncated map coverage"
            : "no exact-path executable mapping object was observed";
        return result;
    }
    result.mappingPath = representative->path;
    result.mappingObjects.assign(mappingObjects.begin(), mappingObjects.end());
    if (mappingObjects.size() > 1U) {
        result.state = ExecutableIdentityState::MappingConflict;
        result.reason = "one exact process identity maps multiple device/inode objects for its executable path";
        return result;
    }
    result.mappingObjectObserved = true;
    result.mappingObject = *mappingObjects.begin();

    FileObjectIdentity currentPath;
    const PathStatState pathState = statPath(normalized, currentPath);
    if (pathState == PathStatState::Missing) {
        result.currentPathMissing = true;
        result.state = ExecutableIdentityState::PathMissing;
        result.reason = "running executable mapping remains present but its current pathname is missing";
        return result;
    }
    if (pathState == PathStatState::Unavailable) {
        result.reason = "current executable pathname metadata is unavailable to the unprivileged analysis process";
        return result;
    }

    result.currentPathObserved = true;
    result.currentPathObject = currentPath;
    if (fileObjectIdentityEqual(result.mappingObject, currentPath)) {
        if (memoryMaps.truncated) {
            result.reason =
                "mapping/current object agree, but truncated executable-map coverage cannot establish unique continuity";
            return result;
        }
        result.state = ExecutableIdentityState::Coherent;
        result.reason = "executable mapping object and current filesystem pathname resolve to the same device/inode";
    } else {
        result.state = ExecutableIdentityState::PathReplaced;
        result.reason = "running executable mapping object differs from the object currently reachable at its pathname";
    }
    return result;
}

} // namespace

const char* executableIdentityStateName(ExecutableIdentityState state) {
    switch (state) {
        case ExecutableIdentityState::Coherent: return "coherent";
        case ExecutableIdentityState::PathReplaced: return "path-replaced";
        case ExecutableIdentityState::PathMissing: return "path-missing";
        case ExecutableIdentityState::MappingConflict: return "mapping-conflict";
        case ExecutableIdentityState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

bool fileObjectIdentityEqual(const FileObjectIdentity& left,
                             const FileObjectIdentity& right) {
    return left.deviceMajor == right.deviceMajor &&
           left.deviceMinor == right.deviceMinor && left.inode == right.inode;
}

std::string fileObjectIdentityLabel(const FileObjectIdentity& identity) {
    std::ostringstream output;
    output << std::hex << identity.deviceMajor << ':' << identity.deviceMinor
           << std::dec << ':' << identity.inode;
    return output.str();
}

std::string executableIdentityKey(int pid, std::uint64_t startTimeTicks) {
    return std::to_string(pid) + ':' + std::to_string(startTimeTicks);
}

std::string executableIdentitySignature(const ExecutableIdentityWitness& witness) {
    std::vector<std::string> mappedObjects;
    for (const auto& object : witness.mappingObjects) {
        mappedObjects.push_back(fileObjectIdentityLabel(object));
    }
    std::string mappingIdentity;
    if (!mappedObjects.empty()) mappingIdentity = canonicalFrame(mappedObjects);
    else if (witness.mappingObjectObserved) mappingIdentity = fileObjectIdentityLabel(witness.mappingObject);
    else mappingIdentity = "-";
    return canonicalFrame({
        "executable-identity-signature-v2", executableIdentityStateName(witness.state),
        witness.executablePath, witness.mappingPath, mappingIdentity,
        witness.currentPathObserved ? fileObjectIdentityLabel(witness.currentPathObject) :
            (witness.currentPathMissing ? "missing" : "unavailable")
    });
}

ExecutableIdentitySnapshot scanExecutableIdentityContinuity(
    const std::map<int, ProcessInfo>& processes,
    const MemoryMapSnapshot& memoryMaps,
    std::size_t maximumProcesses) {
    ExecutableIdentitySnapshot snapshot;
    snapshot.processesConsidered = processes.size();
    std::size_t evaluated = 0U;
    for (const auto& [pid, process] : processes) {
        (void)pid;
        if (evaluated >= maximumProcesses) {
            ++snapshot.truncated;
            continue;
        }
        ++evaluated;
        ExecutableIdentityWitness witness = evaluateProcess(process, memoryMaps);
        ++snapshot.processesEvaluated;
        countState(snapshot, witness.state);
        if (witness.pid > 0 && witness.startTimeTicks > 0U) {
            snapshot.witnesses.emplace(executableIdentityKey(witness.pid, witness.startTimeTicks),
                                       std::move(witness));
        }
    }
    return snapshot;
}

} // namespace rescue
