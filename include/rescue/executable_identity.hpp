#pragma once

#include "rescue/memory_maps.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

enum class ExecutableIdentityState {
    Coherent,
    PathReplaced,
    PathMissing,
    MappingConflict,
    Indeterminate
};

const char* executableIdentityStateName(ExecutableIdentityState state);

struct FileObjectIdentity {
    std::uint64_t deviceMajor{0};
    std::uint64_t deviceMinor{0};
    std::uint64_t inode{0};
};

bool fileObjectIdentityEqual(const FileObjectIdentity& left,
                             const FileObjectIdentity& right);
std::string fileObjectIdentityLabel(const FileObjectIdentity& identity);

struct ExecutableIdentityWitness {
    int pid{-1};
    std::uint64_t startTimeTicks{0};
    std::string processName;
    std::string executablePath;
    std::string mappingPath;
    ExecutableIdentityState state{ExecutableIdentityState::Indeterminate};
    std::string reason;
    bool mappingObjectObserved{false};
    FileObjectIdentity mappingObject;
    std::vector<FileObjectIdentity> mappingObjects;
    bool currentPathObserved{false};
    bool currentPathMissing{false};
    FileObjectIdentity currentPathObject;
};

struct ExecutableIdentitySnapshot {
    std::size_t processesConsidered{0};
    std::size_t processesEvaluated{0};
    std::size_t coherent{0};
    std::size_t pathReplaced{0};
    std::size_t pathMissing{0};
    std::size_t mappingConflict{0};
    std::size_t indeterminate{0};
    std::size_t truncated{0};
    std::map<std::string, ExecutableIdentityWitness> witnesses;
};

std::string executableIdentityKey(int pid, std::uint64_t startTimeTicks);
std::string executableIdentitySignature(const ExecutableIdentityWitness& witness);

ExecutableIdentitySnapshot scanExecutableIdentityContinuity(
    const std::map<int, ProcessInfo>& processes,
    const MemoryMapSnapshot& memoryMaps,
    std::size_t maximumProcesses = 4096U);

} // namespace rescue
