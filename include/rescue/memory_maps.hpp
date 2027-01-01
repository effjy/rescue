#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

enum class ExecutableMappingKind {
    File,
    Anonymous,
    Memfd,
    Deleted,
    Special
};

struct ExecutableMapping;
struct MemoryMapSnapshot;

const char* executableMappingKindName(ExecutableMappingKind kind);

// Validate that the serialized kind/deleted metadata agrees with the path
// classification produced by the bounded /proc maps parser. This keeps the
// collector protocol from accepting a record whose descriptive fields have
// been tampered independently of one another.
bool executableMappingClassificationValid(const ExecutableMapping& mapping);

// Recognize narrowly defined, process-bound JIT mappings. A path label alone
// is never sufficient: the mapping must be writable+executable, the PID/start
// identity must match, and the executable basename must belong to the explicit
// runtime policy.
bool expectedJitWritableExecutableMapping(const ExecutableMapping& mapping,
                                           const ProcessInfo* process);

// Context-only assessment for small anonymous private W+X mappings. This never
// suppresses a finding or changes severity: it only records whether the same
// exact PID/start-time identity also maps libffi plus a GLib-family or Python
// runtime, making an FFI callback/trampoline origin plausible but not proven.
struct ExecutableMemoryRuntimeContext {
    bool libffiLoaded{false};
    bool glibFamilyLoaded{false};
    bool pythonRuntime{false};
    bool plausibleFfiTrampoline{false};
};

ExecutableMemoryRuntimeContext executableMemoryRuntimeContext(
    const ExecutableMapping& mapping,
    const ProcessInfo* process,
    const MemoryMapSnapshot& snapshot);

struct MemoryMapPolicyCounts {
    std::uint64_t expectedJitWritableExecutable{0};
    std::uint64_t unexplainedWritableExecutable{0};
};

MemoryMapPolicyCounts countRetainedMemoryMapPolicy(
    const MemoryMapSnapshot& snapshot,
    const std::map<int, ProcessInfo>& processes);

struct ExecutableMapping {
    int pid{-1};
    std::uint64_t processStartTimeTicks{0};
    std::uint64_t startAddress{0};
    std::uint64_t endAddress{0};
    std::uint64_t fileOffset{0};
    std::uint64_t inode{0};
    bool readable{false};
    bool writable{false};
    bool executable{false};
    bool privateMapping{false};
    bool deleted{false};
    ExecutableMappingKind kind{ExecutableMappingKind::File};
    std::string device;
    std::string path;
};

struct MemoryMapScanLimits {
    std::size_t maximumProcesses{4096U};
    std::size_t maximumRecords{16384U};
    std::size_t maximumRecordsPerProcess{512U};
    std::size_t maximumLines{250000U};
    std::size_t maximumLineBytes{16384U};
    std::size_t maximumPathBytes{4096U};
    int scanIntervalMs{5000};
};

struct MemoryMapSnapshot {
    bool available{true};
    bool truncated{false};
    std::string backend{"proc-maps"};
    std::vector<ExecutableMapping> records;
    std::uint64_t processesConsidered{0};
    std::uint64_t processesScanned{0};
    std::uint64_t unreadableProcesses{0};
    std::uint64_t skippedProcesses{0};
    std::uint64_t linesScanned{0};
    std::uint64_t malformedLines{0};
    std::uint64_t oversizedLines{0};
    std::uint64_t executableMappings{0};
    std::uint64_t recordsTruncated{0};
    std::uint64_t processesTruncated{0};
    std::uint64_t anonymousExecutableMappings{0};
    std::uint64_t memfdExecutableMappings{0};
    std::uint64_t deletedExecutableMappings{0};
    std::uint64_t writableExecutableMappings{0};
    std::uint64_t specialExecutableMappings{0};
};

bool parseProcMapsLine(const std::string& line, int pid,
                       std::uint64_t processStartTimeTicks,
                       std::size_t maximumPathBytes,
                       ExecutableMapping& mapping,
                       std::string& error);

MemoryMapSnapshot scanExecutableMemoryMaps(
    const std::map<int, ProcessInfo>& processes,
    const MemoryMapScanLimits& limits = MemoryMapScanLimits{});

std::string executableMappingIdentity(const ExecutableMapping& mapping);

} // namespace rescue
