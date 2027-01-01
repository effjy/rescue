#include "rescue/memory_maps.hpp"
#include "rescue/util.hpp"

#include <charconv>
#include <chrono>
#include <fstream>
#include <limits>
#include <iterator>
#include <set>
#include <sstream>
#include <string_view>

namespace rescue {
namespace {

bool parseUnsigned(std::string_view value, int base, std::uint64_t& result) {
    if (value.empty()) return false;
    result = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result, base);
    return parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size();
}


std::string executableBasename(const std::string& path) {
    const auto separator = path.find_last_of('/');
    return separator == std::string::npos ? path : path.substr(separator + 1U);
}

bool explicitV8Runtime(const std::string& executable) {
    static const std::set<std::string> names{
        "Discord", "discord", "chrome", "google-chrome", "chromium",
        "chromium-browser", "electron", "node", "nodejs", "code",
        "codium", "slack"
    };
    return names.find(executableBasename(executable)) != names.end();
}

bool sharedObjectName(const std::string& path, std::string_view stem) {
    if (path.empty() || path.front() == '[') return false;
    const std::string name = executableBasename(path);
    return name == stem ||
           (name.size() > stem.size() &&
            std::string_view(name).substr(0U, stem.size()) == stem &&
            name[stem.size()] == '.');
}

bool pythonExecutable(const std::string& path) {
    const std::string name = executableBasename(path);
    return name == "python" || name.rfind("python3", 0U) == 0U;
}

bool hasDeletedSuffix(const std::string& path) {
    static constexpr std::string_view suffix{" (deleted)"};
    return path.size() >= suffix.size() &&
           std::string_view(path).substr(path.size() - suffix.size()) == suffix;
}

ExecutableMappingKind classifyMapping(const std::string& path, bool deleted) {
    if (path.empty()) return ExecutableMappingKind::Anonymous;
    if (path.find("memfd:") != std::string::npos) return ExecutableMappingKind::Memfd;
    if (!path.empty() && path.front() == '[') return ExecutableMappingKind::Special;
    if (deleted) return ExecutableMappingKind::Deleted;
    return ExecutableMappingKind::File;
}

void countMapping(MemoryMapSnapshot& snapshot, const ExecutableMapping& mapping) {
    ++snapshot.executableMappings;
    if (mapping.writable) ++snapshot.writableExecutableMappings;
    switch (mapping.kind) {
        case ExecutableMappingKind::Anonymous:
            ++snapshot.anonymousExecutableMappings;
            break;
        case ExecutableMappingKind::Memfd:
            ++snapshot.memfdExecutableMappings;
            break;
        case ExecutableMappingKind::Special:
            ++snapshot.specialExecutableMappings;
            break;
        case ExecutableMappingKind::Deleted:
            ++snapshot.deletedExecutableMappings;
            break;
        case ExecutableMappingKind::File:
            break;
    }
}

} // namespace

const char* executableMappingKindName(ExecutableMappingKind kind) {
    switch (kind) {
        case ExecutableMappingKind::File: return "file";
        case ExecutableMappingKind::Anonymous: return "anonymous";
        case ExecutableMappingKind::Memfd: return "memfd";
        case ExecutableMappingKind::Deleted: return "deleted";
        case ExecutableMappingKind::Special: return "special";
    }
    return "file";
}

bool executableMappingClassificationValid(const ExecutableMapping& mapping) {
    const bool deleted = hasDeletedSuffix(mapping.path);
    return mapping.deleted == deleted &&
           mapping.kind == classifyMapping(mapping.path, deleted);
}

bool expectedJitWritableExecutableMapping(const ExecutableMapping& mapping,
                                           const ProcessInfo* process) {
    if (!process || !mapping.writable || !mapping.executable ||
        mapping.kind != ExecutableMappingKind::Special ||
        process->pid != mapping.pid ||
        process->startTimeTicks != mapping.processStartTimeTicks ||
        process->exe.empty()) {
        return false;
    }
    const std::string executable = executableBasename(process->exe);
    if (mapping.path == "[anon:js-executable-memory]") {
        return executable == "firefox";
    }
    if (mapping.path == "[anon:v8]") {
        return explicitV8Runtime(process->exe);
    }
    return false;
}

ExecutableMemoryRuntimeContext executableMemoryRuntimeContext(
    const ExecutableMapping& mapping,
    const ProcessInfo* process,
    const MemoryMapSnapshot& snapshot) {
    ExecutableMemoryRuntimeContext context;
    if (!process || process->pid != mapping.pid ||
        process->startTimeTicks != mapping.processStartTimeTicks) {
        return context;
    }

    context.pythonRuntime = pythonExecutable(process->exe);
    for (const auto& candidate : snapshot.records) {
        if (candidate.pid != mapping.pid ||
            candidate.processStartTimeTicks != mapping.processStartTimeTicks ||
            !candidate.executable) {
            continue;
        }
        if (sharedObjectName(candidate.path, "libffi.so")) {
            context.libffiLoaded = true;
        }
        if (sharedObjectName(candidate.path, "libglib-2.0.so") ||
            sharedObjectName(candidate.path, "libgobject-2.0.so") ||
            sharedObjectName(candidate.path, "libgio-2.0.so") ||
            sharedObjectName(candidate.path, "libgirepository-2.0.so") ||
            sharedObjectName(candidate.path, "libgirepository-1.0.so")) {
            context.glibFamilyLoaded = true;
        }
        if (sharedObjectName(candidate.path, "libpython3.so") ||
            candidate.path.find("/libpython3.") != std::string::npos) {
            context.pythonRuntime = true;
        }
    }

    const std::uint64_t bytes = mapping.endAddress > mapping.startAddress
        ? mapping.endAddress - mapping.startAddress : 0U;
    context.plausibleFfiTrampoline =
        mapping.writable && mapping.executable && mapping.privateMapping &&
        mapping.kind == ExecutableMappingKind::Anonymous &&
        bytes > 0U && bytes <= 65536U &&
        context.libffiLoaded && (context.glibFamilyLoaded || context.pythonRuntime);
    return context;
}

MemoryMapPolicyCounts countRetainedMemoryMapPolicy(
    const MemoryMapSnapshot& snapshot,
    const std::map<int, ProcessInfo>& processes) {
    MemoryMapPolicyCounts counts;
    for (const auto& mapping : snapshot.records) {
        if (!mapping.writable || !mapping.executable) continue;
        const auto found = processes.find(mapping.pid);
        const ProcessInfo* process = found == processes.end() ? nullptr : &found->second;
        if (expectedJitWritableExecutableMapping(mapping, process)) {
            ++counts.expectedJitWritableExecutable;
        } else {
            ++counts.unexplainedWritableExecutable;
        }
    }
    return counts;
}

bool parseProcMapsLine(const std::string& line, int pid,
                       std::uint64_t processStartTimeTicks,
                       std::size_t maximumPathBytes,
                       ExecutableMapping& mapping,
                       std::string& error) {
    error.clear();
    std::istringstream input(line);
    std::string addresses;
    std::string permissions;
    std::string offsetText;
    std::string device;
    std::string inodeText;
    if (!(input >> addresses >> permissions >> offsetText >> device >> inodeText)) {
        error = "missing proc maps fields";
        return false;
    }
    if (permissions.size() != 4U ||
        (permissions[0] != 'r' && permissions[0] != '-') ||
        (permissions[1] != 'w' && permissions[1] != '-') ||
        (permissions[2] != 'x' && permissions[2] != '-') ||
        (permissions[3] != 'p' && permissions[3] != 's')) {
        error = "invalid proc maps permissions";
        return false;
    }
    const auto separator = addresses.find('-');
    if (separator == std::string::npos || separator == 0U ||
        separator + 1U >= addresses.size()) {
        error = "invalid proc maps address range";
        return false;
    }

    std::uint64_t startAddress = 0;
    std::uint64_t endAddress = 0;
    std::uint64_t fileOffset = 0;
    std::uint64_t inode = 0;
    if (!parseUnsigned(std::string_view(addresses).substr(0U, separator), 16, startAddress) ||
        !parseUnsigned(std::string_view(addresses).substr(separator + 1U), 16, endAddress) ||
        startAddress >= endAddress ||
        !parseUnsigned(offsetText, 16, fileOffset) ||
        !parseUnsigned(inodeText, 10, inode)) {
        error = "invalid proc maps numeric field";
        return false;
    }

    std::string path;
    std::getline(input, path);
    const auto first = path.find_first_not_of(" \t");
    if (first == std::string::npos) path.clear();
    else path.erase(0U, first);
    if (path.size() > maximumPathBytes) {
        error = "proc maps path exceeds configured limit";
        return false;
    }

    ExecutableMapping result;
    result.pid = pid;
    result.processStartTimeTicks = processStartTimeTicks;
    result.startAddress = startAddress;
    result.endAddress = endAddress;
    result.fileOffset = fileOffset;
    result.inode = inode;
    result.readable = permissions[0] == 'r';
    result.writable = permissions[1] == 'w';
    result.executable = permissions[2] == 'x';
    result.privateMapping = permissions[3] == 'p';
    result.device = std::move(device);
    result.path = std::move(path);
    result.deleted = hasDeletedSuffix(result.path);
    result.kind = classifyMapping(result.path, result.deleted);
    mapping = std::move(result);
    return true;
}

MemoryMapSnapshot scanExecutableMemoryMaps(
    const std::map<int, ProcessInfo>& processes,
    const MemoryMapScanLimits& limits) {
    using Steady = std::chrono::steady_clock;
    std::uint64_t inventoryFingerprint = 1469598103934665603ULL;
    for (const auto& [pid, process] : processes) {
        inventoryFingerprint ^= static_cast<std::uint64_t>(static_cast<std::uint32_t>(pid));
        inventoryFingerprint *= 1099511628211ULL;
        inventoryFingerprint ^= process.startTimeTicks;
        inventoryFingerprint *= 1099511628211ULL;
    }
    static MemoryMapSnapshot cached;
    static Steady::time_point captured{};
    static MemoryMapScanLimits cachedLimits;
    static std::uint64_t cachedFingerprint = 0U;
    const auto now = Steady::now();
    const bool sameLimits = cachedLimits.maximumProcesses == limits.maximumProcesses &&
        cachedLimits.maximumRecords == limits.maximumRecords &&
        cachedLimits.maximumRecordsPerProcess == limits.maximumRecordsPerProcess &&
        cachedLimits.maximumLines == limits.maximumLines &&
        cachedLimits.maximumLineBytes == limits.maximumLineBytes &&
        cachedLimits.maximumPathBytes == limits.maximumPathBytes &&
        cachedLimits.scanIntervalMs == limits.scanIntervalMs;
    if (captured != Steady::time_point{} && sameLimits &&
        cachedFingerprint == inventoryFingerprint && limits.scanIntervalMs > 0 &&
        now - captured < std::chrono::milliseconds(limits.scanIntervalMs)) {
        return cached;
    }

    MemoryMapSnapshot snapshot;
    snapshot.processesConsidered = static_cast<std::uint64_t>(processes.size());
    if (limits.maximumProcesses == 0U || limits.maximumRecords == 0U ||
        limits.maximumRecordsPerProcess == 0U || limits.maximumLines == 0U ||
        limits.maximumLineBytes == 0U || limits.maximumPathBytes == 0U) {
        snapshot.available = false;
        snapshot.truncated = true;
        snapshot.skippedProcesses = snapshot.processesConsidered;
        return snapshot;
    }

    std::size_t processed = 0U;
    bool lineLimitReached = false;
    for (const auto& [pid, process] : processes) {
        if (processed >= limits.maximumProcesses || lineLimitReached) {
            ++snapshot.skippedProcesses;
            snapshot.truncated = true;
            continue;
        }
        ++processed;

        const std::uint64_t startBefore = readProcessStartTimeTicks(pid);
        if (!processGenerationStable(process.startTimeTicks, startBefore, startBefore)) {
            ++snapshot.unreadableProcesses;
            continue;
        }

        const std::string path = "/proc/" + std::to_string(pid) + "/maps";
        std::ifstream input(path);
        if (!input) {
            ++snapshot.unreadableProcesses;
            continue;
        }

        MemoryMapSnapshot processSnapshot;
        std::size_t retainedForProcess = 0U;
        bool processTruncated = false;
        std::string line;
        while (std::getline(input, line)) {
            if (snapshot.linesScanned >= limits.maximumLines) {
                lineLimitReached = true;
                snapshot.truncated = true;
                processTruncated = true;
                break;
            }
            ++snapshot.linesScanned;
            if (line.size() > limits.maximumLineBytes) {
                ++snapshot.oversizedLines;
                snapshot.truncated = true;
                continue;
            }
            ExecutableMapping mapping;
            std::string error;
            if (!parseProcMapsLine(line, pid, process.startTimeTicks,
                                   limits.maximumPathBytes, mapping, error)) {
                ++snapshot.malformedLines;
                snapshot.truncated = true;
                continue;
            }
            if (!mapping.executable) continue;
            countMapping(processSnapshot, mapping);
            if (snapshot.records.size() + processSnapshot.records.size() >=
                    limits.maximumRecords ||
                retainedForProcess >= limits.maximumRecordsPerProcess) {
                ++processSnapshot.recordsTruncated;
                snapshot.truncated = true;
                processTruncated = true;
                continue;
            }
            processSnapshot.records.push_back(std::move(mapping));
            ++retainedForProcess;
        }

        const std::uint64_t startAfter = readProcessStartTimeTicks(pid);
        if (!processGenerationStable(process.startTimeTicks, startBefore, startAfter)) {
            ++snapshot.unreadableProcesses;
            continue;
        }

        ++snapshot.processesScanned;
        snapshot.executableMappings += processSnapshot.executableMappings;
        snapshot.recordsTruncated += processSnapshot.recordsTruncated;
        snapshot.anonymousExecutableMappings += processSnapshot.anonymousExecutableMappings;
        snapshot.memfdExecutableMappings += processSnapshot.memfdExecutableMappings;
        snapshot.deletedExecutableMappings += processSnapshot.deletedExecutableMappings;
        snapshot.writableExecutableMappings += processSnapshot.writableExecutableMappings;
        snapshot.specialExecutableMappings += processSnapshot.specialExecutableMappings;
        snapshot.records.insert(snapshot.records.end(),
                                std::make_move_iterator(processSnapshot.records.begin()),
                                std::make_move_iterator(processSnapshot.records.end()));
        if (processTruncated) ++snapshot.processesTruncated;
    }
    cached = snapshot;
    captured = now;
    cachedLimits = limits;
    cachedFingerprint = inventoryFingerprint;
    return snapshot;
}

std::string executableMappingIdentity(const ExecutableMapping& mapping) {
    std::ostringstream output;
    output << mapping.pid << ':' << mapping.processStartTimeTicks << ':'
           << std::hex << mapping.startAddress << '-' << mapping.endAddress << ':'
           << executableMappingKindName(mapping.kind) << ':'
           << (mapping.readable ? 'r' : '-')
           << (mapping.writable ? 'w' : '-')
           << (mapping.executable ? 'x' : '-')
           << (mapping.privateMapping ? 'p' : 's') << ':'
           << mapping.fileOffset << ':' << mapping.inode << ':' << mapping.path;
    return output.str();
}

} // namespace rescue
