#include "rescue/persistence_coherence.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <cerrno>
#include <fcntl.h>
#include <filesystem>
#include <set>
#include <sstream>
#include <string_view>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;
constexpr std::string_view kDeletedSuffix{" (deleted)"};

std::string trimCopy(const std::string& value) {
    std::size_t first = 0U;
    while (first < value.size() &&
           (value[first] == ' ' || value[first] == '\t' || value[first] == '\r')) {
        ++first;
    }
    std::size_t last = value.size();
    while (last > first &&
           (value[last - 1U] == ' ' || value[last - 1U] == '\t' ||
            value[last - 1U] == '\r')) {
        --last;
    }
    return value.substr(first, last - first);
}

bool endsWith(const std::string& value, std::string_view suffix) {
    return value.size() >= suffix.size() &&
           std::string_view(value).substr(value.size() - suffix.size()) == suffix;
}

std::string normalizedExecutablePath(const std::string& value) {
    if (endsWith(value, kDeletedSuffix)) {
        return value.substr(0U, value.size() - kDeletedSuffix.size());
    }
    return value;
}

bool readBoundedRegularFile(const std::string& path, std::size_t maximumBytes,
                            std::string& content, std::string& reason) {
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        reason = "effective unit file could not be opened without following symlinks";
        return false;
    }
    struct DescriptorCloser {
        int fd;
        ~DescriptorCloser() { if (fd >= 0) (void)::close(fd); }
    } closer{descriptor};

    struct stat before {};
    if (::fstat(descriptor, &before) != 0 || !S_ISREG(before.st_mode)) {
        reason = "effective unit path is not a stable regular file";
        return false;
    }
    if (before.st_size < 0 || static_cast<std::uint64_t>(before.st_size) >
            static_cast<std::uint64_t>(maximumBytes)) {
        reason = "effective unit file exceeds bounded parser size";
        return false;
    }

    content.clear();
    content.reserve(static_cast<std::size_t>(before.st_size));
    char buffer[4096];
    while (true) {
        const ssize_t count = ::read(descriptor, buffer, sizeof(buffer));
        if (count == 0) break;
        if (count < 0) {
            if (errno == EINTR) continue;
            reason = "effective unit file read failed";
            return false;
        }
        const std::size_t amount = static_cast<std::size_t>(count);
        if (content.size() > maximumBytes || amount > maximumBytes - content.size()) {
            reason = "effective unit file exceeds bounded parser size";
            return false;
        }
        content.append(buffer, amount);
    }

    struct stat after {};
    if (::fstat(descriptor, &after) != 0 || before.st_dev != after.st_dev ||
        before.st_ino != after.st_ino || before.st_size != after.st_size ||
        before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
        before.st_mtim.tv_nsec != after.st_mtim.tv_nsec) {
        reason = "effective unit file changed while it was being parsed";
        return false;
    }
    return true;
}

bool directoryHasDropIn(const std::string& directory, bool& unavailable) {
    std::error_code error;
    const fs::file_status status = fs::status(directory, error);
    if (error) {
        if (error.value() == ENOENT || error.value() == ENOTDIR) return false;
        unavailable = true;
        return false;
    }
    if (!fs::exists(status)) return false;
    if (!fs::is_directory(status)) {
        unavailable = true;
        return false;
    }
    fs::directory_iterator iterator(directory, fs::directory_options::skip_permission_denied, error);
    if (error) {
        unavailable = true;
        return false;
    }
    const fs::directory_iterator end;
    while (iterator != end) {
        const std::string name = iterator->path().filename().string();
        if (endsWith(name, ".conf")) return true;
        iterator.increment(error);
        if (error) {
            unavailable = true;
            return false;
        }
    }
    return false;
}

bool unitHasDropIns(const std::vector<std::string>& roots, const std::string& unitName,
                    bool& unavailable) {
    unavailable = false;
    for (const auto& root : roots) {
        if (directoryHasDropIn((fs::path(root) / (unitName + ".d")).string(), unavailable)) {
            return true;
        }
        if (unavailable) return false;
    }
    return false;
}

bool pathHasParentTraversal(const std::string& path) {
    fs::path parsed(path);
    for (const auto& component : parsed) {
        if (component == "..") return true;
    }
    return false;
}

bool parseSimpleAbsoluteExec(const std::string& value, std::string& executable,
                             std::string& reason) {
    const std::string trimmed = trimCopy(value);
    if (trimmed.empty()) {
        reason = "ExecStart reset/empty value is unsupported";
        return false;
    }
    if (trimmed.front() != '/') {
        reason = "ExecStart is not a simple absolute executable path";
        return false;
    }
    std::size_t end = 0U;
    while (end < trimmed.size() && trimmed[end] != ' ' && trimmed[end] != '\t') ++end;
    executable = trimmed.substr(0U, end);
    if (executable.empty() || executable.size() > 4096U) {
        reason = "ExecStart executable path is empty or exceeds parser bound";
        return false;
    }
    if (executable.find('\\') != std::string::npos ||
        executable.find('"') != std::string::npos ||
        executable.find('\'') != std::string::npos ||
        executable.find('%') != std::string::npos ||
        executable.find('$') != std::string::npos ||
        pathHasParentTraversal(executable)) {
        reason = "ExecStart uses quoting/escaping/specifiers/environment/traversal not modeled by v1";
        return false;
    }
    return true;
}

SystemdServiceDeclaration parseDeclaration(const std::string& unitName,
                                           const std::string& sourcePath,
                                           const std::vector<std::string>& roots,
                                           const PersistenceCoherenceLimits& limits) {
    SystemdServiceDeclaration declaration;
    declaration.unitName = unitName;
    declaration.sourcePath = sourcePath;

    std::error_code symlinkError;
    if (fs::is_symlink(fs::symlink_status(sourcePath, symlinkError))) {
        declaration.reason = "effective unit path is a symlink/alias; alias resolution is not modeled";
        return declaration;
    }
    if (symlinkError) {
        declaration.reason = "effective unit path metadata is unavailable";
        return declaration;
    }

    bool dropInUnavailable = false;
    declaration.dropInsPresent = unitHasDropIns(roots, unitName, dropInUnavailable);
    if (dropInUnavailable) {
        declaration.reason = "drop-in visibility is unavailable; effective ExecStart cannot be established";
        return declaration;
    }
    if (declaration.dropInsPresent) {
        declaration.reason = "unit has drop-in overrides; effective ExecStart is not reconstructed by v1";
        return declaration;
    }

    std::string content;
    if (!readBoundedRegularFile(sourcePath, limits.maximumUnitFileBytes,
                                content, declaration.reason)) {
        return declaration;
    }

    bool inService = false;
    std::size_t execStarts = 0U;
    std::string execValue;
    bool unsupportedPathContext = false;
    std::istringstream input(content);
    std::string line;
    while (std::getline(input, line)) {
        const std::string trimmed = trimCopy(line);
        if (trimmed.empty() || trimmed.front() == '#' || trimmed.front() == ';') continue;
        if (trimmed.front() == '[' && trimmed.back() == ']') {
            inService = trimmed == "[Service]";
            continue;
        }
        if (!inService) continue;
        if (!trimmed.empty() && trimmed.back() == '\\') {
            declaration.reason = "Service section uses line continuation not modeled by v1";
            return declaration;
        }
        if (trimmed.rfind("RootDirectory=", 0U) == 0U ||
            trimmed.rfind("RootImage=", 0U) == 0U) {
            const auto separator = trimmed.find('=');
            if (separator != std::string::npos &&
                !trimCopy(trimmed.substr(separator + 1U)).empty()) {
                unsupportedPathContext = true;
            }
        }
        if (trimmed.rfind("ExecStart=", 0U) != 0U) continue;
        ++execStarts;
        execValue = trimmed.substr(std::string("ExecStart=").size());
    }

    if (unsupportedPathContext) {
        declaration.reason = "RootDirectory/RootImage changes executable path interpretation";
        return declaration;
    }
    if (execStarts == 0U) {
        declaration.reason = "service unit has no ExecStart declaration";
        return declaration;
    }
    if (execStarts != 1U) {
        declaration.reason = "service unit has multiple/reset ExecStart directives; effective command is unsupported";
        return declaration;
    }
    if (!parseSimpleAbsoluteExec(execValue, declaration.declaredExecutable,
                                 declaration.reason)) {
        return declaration;
    }

    declaration.supported = true;
    struct stat target {};
    if (::stat(declaration.declaredExecutable.c_str(), &target) == 0) {
        declaration.targetObjectObserved = true;
        declaration.targetObject.deviceMajor = static_cast<std::uint64_t>(::major(target.st_dev));
        declaration.targetObject.deviceMinor = static_cast<std::uint64_t>(::minor(target.st_dev));
        declaration.targetObject.inode = static_cast<std::uint64_t>(target.st_ino);
        declaration.reason = "simple absolute ExecStart target parsed and current filesystem object observed";
    } else if (errno == ENOENT || errno == ENOTDIR) {
        declaration.targetMissing = true;
        declaration.reason = "simple absolute ExecStart target parsed but current pathname is missing";
    } else {
        declaration.reason = "simple absolute ExecStart parsed but target metadata is unavailable";
    }
    return declaration;
}

bool cgroupContainsUnit(const std::string& cgroup, const std::string& unitName) {
    std::size_t start = 0U;
    while (start <= cgroup.size()) {
        const std::size_t end = cgroup.find('/', start);
        const std::size_t length = end == std::string::npos ? cgroup.size() - start : end - start;
        if (length == unitName.size() && cgroup.compare(start, length, unitName) == 0) return true;
        if (end == std::string::npos) break;
        start = end + 1U;
    }
    return false;
}

bool relationHasMappedObject(const ExecutableIdentityWitness& witness,
                             const FileObjectIdentity& object) {
    for (const auto& mapped : witness.mappingObjects) {
        if (fileObjectIdentityEqual(mapped, object)) return true;
    }
    return witness.mappingObjectObserved && fileObjectIdentityEqual(witness.mappingObject, object);
}

std::string relationKey(const std::string& unit, int pid, std::uint64_t startTicks) {
    if (pid <= 0 || startTicks == 0U) return unit + "|declaration";
    return unit + "|" + std::to_string(pid) + ':' + std::to_string(startTicks);
}

void countState(PersistenceTransitionCoherenceSnapshot& snapshot,
                PersistenceCoherenceState state) {
    switch (state) {
        case PersistenceCoherenceState::Coherent: ++snapshot.coherent; break;
        case PersistenceCoherenceState::TargetObjectDivergence:
            ++snapshot.targetObjectDivergence; ++snapshot.positiveSeams; break;
        case PersistenceCoherenceState::TargetMissing:
            ++snapshot.targetMissing; ++snapshot.positiveSeams; break;
        case PersistenceCoherenceState::MappingConflict:
            ++snapshot.mappingConflict; ++snapshot.positiveSeams; break;
        case PersistenceCoherenceState::NoRunningTarget: ++snapshot.noRunningTarget; break;
        case PersistenceCoherenceState::UnsupportedDeclaration:
            ++snapshot.unsupportedDeclaration; break;
        case PersistenceCoherenceState::Indeterminate: ++snapshot.indeterminate; break;
    }
}

PersistenceCoherenceRelation baseRelation(const SystemdServiceDeclaration& declaration) {
    PersistenceCoherenceRelation relation;
    relation.unitName = declaration.unitName;
    relation.unitPath = declaration.sourcePath;
    relation.declaredExecutable = declaration.declaredExecutable;
    relation.targetObjectObserved = declaration.targetObjectObserved;
    relation.targetMissing = declaration.targetMissing;
    relation.targetObject = declaration.targetObject;
    return relation;
}

void relationTopology(const PersistenceCoherenceRelation& relation,
                      std::set<std::string>& relationNodes,
                      std::set<std::string>& relationEdges) {
    const std::string unitNode = "unit:" + relation.unitName;
    relationNodes.insert(unitNode);
    if (!relation.declaredExecutable.empty()) {
        const std::string pathNode = "path:" + relation.declaredExecutable;
        relationNodes.insert(pathNode);
        relationEdges.insert("declares|" + unitNode + '|' + pathNode);
        if (relation.targetObjectObserved) {
            const std::string objectNode = "object:" + fileObjectIdentityLabel(relation.targetObject);
            relationNodes.insert(objectNode);
            relationEdges.insert("names|" + pathNode + '|' + objectNode);
        }
    }
    if (relation.pid <= 0 || relation.startTimeTicks == 0U) return;
    const std::string processNode = "process:" + std::to_string(relation.pid) + ':' +
        std::to_string(relation.startTimeTicks);
    relationNodes.insert(processNode);
    relationEdges.insert("cgroup|" + processNode + '|' + unitNode);
    for (const auto& object : relation.mappedObjects) {
        const std::string objectNode = "object:" + fileObjectIdentityLabel(object);
        relationNodes.insert(objectNode);
        relationEdges.insert("maps|" + processNode + '|' + objectNode);
    }
}

bool retainRelation(PersistenceTransitionCoherenceSnapshot& snapshot,
                    PersistenceCoherenceRelation relation,
                    std::set<std::string>& nodes,
                    std::set<std::string>& edges,
                    const PersistenceCoherenceLimits& limits) {
    if (snapshot.relations.size() >= limits.maximumRelations) {
        ++snapshot.boundedOmitted;
        return false;
    }

    std::set<std::string> relationNodes;
    std::set<std::string> relationEdges;
    relationTopology(relation, relationNodes, relationEdges);

    std::size_t newNodes = 0U;
    for (const auto& node : relationNodes) {
        if (nodes.find(node) == nodes.end()) ++newNodes;
    }
    std::size_t newEdges = 0U;
    for (const auto& edge : relationEdges) {
        if (edges.find(edge) == edges.end()) ++newEdges;
    }
    if (nodes.size() > limits.maximumNodes ||
        newNodes > limits.maximumNodes - nodes.size() ||
        edges.size() > limits.maximumEdges ||
        newEdges > limits.maximumEdges - edges.size()) {
        ++snapshot.boundedOmitted;
        return false;
    }

    const auto inserted = snapshot.relations.emplace(relation.key, std::move(relation));
    if (!inserted.second) return false;
    nodes.insert(relationNodes.begin(), relationNodes.end());
    edges.insert(relationEdges.begin(), relationEdges.end());
    countState(snapshot, inserted.first->second.state);
    return true;
}

} // namespace

const char* persistenceCoherenceStateName(PersistenceCoherenceState state) {
    switch (state) {
        case PersistenceCoherenceState::Coherent: return "coherent";
        case PersistenceCoherenceState::TargetObjectDivergence: return "target-object-divergence";
        case PersistenceCoherenceState::TargetMissing: return "target-missing";
        case PersistenceCoherenceState::MappingConflict: return "mapping-conflict";
        case PersistenceCoherenceState::NoRunningTarget: return "no-running-target";
        case PersistenceCoherenceState::UnsupportedDeclaration: return "unsupported-declaration";
        case PersistenceCoherenceState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

bool persistenceCoherenceStateIsPositive(PersistenceCoherenceState state) {
    return state == PersistenceCoherenceState::TargetObjectDivergence ||
           state == PersistenceCoherenceState::TargetMissing ||
           state == PersistenceCoherenceState::MappingConflict;
}

const char* persistenceCoherenceTransitionName(PersistenceCoherenceTransition transition) {
    switch (transition) {
        case PersistenceCoherenceTransition::None: return "none";
        case PersistenceCoherenceTransition::EnteredSeam: return "entered-seam";
        case PersistenceCoherenceTransition::ChangedSeam: return "changed-seam";
        case PersistenceCoherenceTransition::ResolvedSeam: return "resolved-seam";
        case PersistenceCoherenceTransition::SeamBecameIndeterminate:
            return "seam-became-indeterminate";
        case PersistenceCoherenceTransition::SeamRelationEnded: return "seam-relation-ended";
    }
    return "none";
}

PersistenceCoherenceTransition classifyPersistenceCoherenceTransition(
    PersistenceCoherenceState previous,
    PersistenceCoherenceState current,
    bool relationshipChanged) {
    const bool previousPositive = persistenceCoherenceStateIsPositive(previous);
    const bool currentPositive = persistenceCoherenceStateIsPositive(current);
    if (!previousPositive && currentPositive) return PersistenceCoherenceTransition::EnteredSeam;
    if (previousPositive && currentPositive &&
        (previous != current || relationshipChanged)) {
        return PersistenceCoherenceTransition::ChangedSeam;
    }
    if (previousPositive &&
        (current == PersistenceCoherenceState::Coherent ||
         current == PersistenceCoherenceState::NoRunningTarget)) {
        return PersistenceCoherenceTransition::ResolvedSeam;
    }
    if (previousPositive &&
        (current == PersistenceCoherenceState::Indeterminate ||
         current == PersistenceCoherenceState::UnsupportedDeclaration)) {
        return PersistenceCoherenceTransition::SeamBecameIndeterminate;
    }
    return PersistenceCoherenceTransition::None;
}

std::vector<std::string> defaultSystemdServiceRoots() {
    return {"/etc/systemd/system", "/run/systemd/system",
            "/usr/local/lib/systemd/system", "/usr/lib/systemd/system"};
}

SystemdServiceDeclarationSnapshot scanSystemdServiceDeclarations(
    const std::vector<std::string>& roots,
    const PersistenceCoherenceLimits& limits) {
    SystemdServiceDeclarationSnapshot snapshot;
    std::set<std::string> seen;
    for (const auto& root : roots) {
        std::error_code statusError;
        const fs::file_status rootStatus = fs::status(root, statusError);
        if (statusError) {
            if (statusError.value() != ENOENT && statusError.value() != ENOTDIR) {
                ++snapshot.unreadableRoots;
                snapshot.precedenceVisibilityComplete = false;
            }
            continue;
        }
        if (!fs::exists(rootStatus)) continue;
        if (!fs::is_directory(rootStatus)) {
            ++snapshot.unreadableRoots;
            snapshot.precedenceVisibilityComplete = false;
            continue;
        }

        std::error_code error;
        fs::directory_iterator iterator(root, fs::directory_options::skip_permission_denied, error);
        if (error) {
            ++snapshot.unreadableRoots;
            snapshot.precedenceVisibilityComplete = false;
            continue;
        }
        const fs::directory_iterator end;
        while (iterator != end) {
            const std::string name = iterator->path().filename().string();
            if (endsWith(name, ".service") && seen.insert(name).second) {
                if (snapshot.unitsConsidered >= limits.maximumUnits) {
                    ++snapshot.truncated;
                } else {
                    ++snapshot.unitsConsidered;
                    SystemdServiceDeclaration declaration =
                        parseDeclaration(name, iterator->path().string(), roots, limits);
                    if (declaration.supported) ++snapshot.supported;
                    else ++snapshot.unsupported;
                    snapshot.declarations.emplace(name, std::move(declaration));
                }
            }
            iterator.increment(error);
            if (error) {
                ++snapshot.unreadableRoots;
                snapshot.precedenceVisibilityComplete = false;
                break;
            }
        }
    }
    return snapshot;
}

PersistenceTransitionCoherenceSnapshot buildPersistenceTransitionCoherence(
    const SystemdServiceDeclarationSnapshot& declarations,
    const std::map<int, ProcessInfo>& processes,
    const ExecutableIdentitySnapshot& executableIdentity,
    const PersistenceCoherenceLimits& limits) {
    PersistenceTransitionCoherenceSnapshot snapshot;
    snapshot.declarationsConsidered = declarations.unitsConsidered;
    snapshot.declarationsSupported = declarations.supported;
    snapshot.declarationsUnsupported = declarations.unsupported;
    snapshot.precedenceVisibilityComplete = declarations.precedenceVisibilityComplete;
    snapshot.boundedOmitted += declarations.truncated;
    std::set<std::string> nodes;
    std::set<std::string> edges;

    for (const auto& entry : declarations.declarations) {
        const SystemdServiceDeclaration& declaration = entry.second;
        if (!declarations.precedenceVisibilityComplete) {
            PersistenceCoherenceRelation relation = baseRelation(declaration);
            relation.key = relationKey(declaration.unitName, -1, 0U);
            relation.state = PersistenceCoherenceState::Indeterminate;
            relation.reason = "systemd unit-root precedence visibility is incomplete";
            (void)retainRelation(snapshot, std::move(relation), nodes, edges, limits);
            continue;
        }

        if (!declaration.supported) {
            PersistenceCoherenceRelation relation = baseRelation(declaration);
            relation.key = relationKey(declaration.unitName, -1, 0U);
            relation.state = PersistenceCoherenceState::UnsupportedDeclaration;
            relation.reason = declaration.reason;
            (void)retainRelation(snapshot, std::move(relation), nodes, edges, limits);
            continue;
        }

        if (!declaration.targetObjectObserved && !declaration.targetMissing) {
            PersistenceCoherenceRelation relation = baseRelation(declaration);
            relation.key = relationKey(declaration.unitName, -1, 0U);
            relation.state = PersistenceCoherenceState::Indeterminate;
            relation.reason = "declared ExecStart target metadata is unavailable";
            (void)retainRelation(snapshot, std::move(relation), nodes, edges, limits);
            continue;
        }

        std::size_t serviceProcesses = 0U;
        std::size_t inspectedProcesses = 0U;
        std::size_t matchedRelations = 0U;
        bool processBoundReached = false;
        for (const auto& processEntry : processes) {
            const ProcessInfo& process = processEntry.second;
            if (!cgroupContainsUnit(process.cgroup, declaration.unitName)) continue;
            ++serviceProcesses;
            if (inspectedProcesses >= limits.maximumProcessesPerUnit) {
                processBoundReached = true;
                continue;
            }
            ++inspectedProcesses;
            if (process.pid <= 0 || process.startTimeTicks == 0U) continue;

            const std::string key = executableIdentityKey(process.pid, process.startTimeTicks);
            const auto witnessEntry = executableIdentity.witnesses.find(key);
            const bool pathMatches =
                normalizedExecutablePath(process.exe) == declaration.declaredExecutable;
            bool objectMatches = false;
            if (declaration.targetObjectObserved &&
                witnessEntry != executableIdentity.witnesses.end()) {
                objectMatches = relationHasMappedObject(witnessEntry->second,
                                                        declaration.targetObject);
            }
            if (!pathMatches && !objectMatches) continue;
            PersistenceCoherenceRelation relation = baseRelation(declaration);
            relation.pid = process.pid;
            relation.startTimeTicks = process.startTimeTicks;
            relation.processName = process.name;
            relation.processExecutable = process.exe;
            relation.cgroup = process.cgroup;
            relation.key = relationKey(declaration.unitName, process.pid,
                                       process.startTimeTicks);

            if (witnessEntry == executableIdentity.witnesses.end()) {
                relation.state = PersistenceCoherenceState::Indeterminate;
                relation.reason = "service-cgroup process matches declared target path but exact executable-identity witness is unavailable";
            } else {
                const ExecutableIdentityWitness& witness = witnessEntry->second;
                relation.mappedObjects = witness.mappingObjects;
                if (relation.mappedObjects.empty() && witness.mappingObjectObserved) {
                    relation.mappedObjects.push_back(witness.mappingObject);
                }
                if (pathMatches) {
                    switch (witness.state) {
                        case ExecutableIdentityState::Coherent:
                            relation.state = declaration.targetObjectObserved &&
                                    fileObjectIdentityEqual(
                                        witness.currentPathObject, declaration.targetObject)
                                ? PersistenceCoherenceState::Coherent
                                : PersistenceCoherenceState::Indeterminate;
                            relation.reason = relation.state == PersistenceCoherenceState::Coherent
                                ? "service cgroup, declared ExecStart path, current object, and mapped executable object agree"
                                : "process executable path is coherent but declared target object changed during cross-view evaluation";
                            break;
                        case ExecutableIdentityState::PathReplaced:
                            relation.state = PersistenceCoherenceState::TargetObjectDivergence;
                            relation.reason = "service process still maps an older executable object while its declared ExecStart pathname names a different object";
                            break;
                        case ExecutableIdentityState::PathMissing:
                            relation.state = PersistenceCoherenceState::TargetMissing;
                            relation.reason = "service process retains an executable mapping but its declared ExecStart pathname is missing";
                            break;
                        case ExecutableIdentityState::MappingConflict:
                            relation.state = PersistenceCoherenceState::MappingConflict;
                            relation.reason = "exact service process maps multiple executable objects for the declared ExecStart pathname";
                            break;
                        case ExecutableIdentityState::Indeterminate:
                            relation.state = PersistenceCoherenceState::Indeterminate;
                            relation.reason = "service/process relationship is visible but executable object continuity is indeterminate: " + witness.reason;
                            break;
                    }
                } else if (objectMatches) {
                    relation.state = PersistenceCoherenceState::Coherent;
                    relation.reason = "service cgroup process maps the same current object as the declared ExecStart target through an alternate pathname";
                } else {
                    relation.state = PersistenceCoherenceState::Indeterminate;
                    relation.reason = "runtime service process could not be reconciled to the declared executable target";
                }
            }

            ++matchedRelations;
            if (retainRelation(snapshot, std::move(relation), nodes, edges, limits)) {
                ++snapshot.runtimeMatched;
            }
        }

        if (matchedRelations == 0U) {
            PersistenceCoherenceRelation relation = baseRelation(declaration);
            relation.key = relationKey(declaration.unitName, -1, 0U);
            if (processBoundReached) {
                relation.state = PersistenceCoherenceState::Indeterminate;
                relation.reason = "service cgroup process bound was reached before a declared-target runtime match could be established";
            } else {
                relation.state = PersistenceCoherenceState::NoRunningTarget;
                if (declaration.targetMissing) {
                    relation.reason = serviceProcesses == 0U
                        ? "declared ExecStart pathname is missing, but no current process was observed in the service cgroup; without a runtime binding this remains neutral configuration context"
                        : "declared ExecStart pathname is missing and the service cgroup has runtime processes, but none can be bound to that target under conservative path/object rules";
                } else {
                    relation.reason = serviceProcesses == 0U
                        ? "no current process was observed in the service cgroup; this is neutral and does not prove the unit is inactive"
                        : "service cgroup has runtime processes, but none can be bound to the declared target under conservative path/object rules";
                }
            }
            (void)retainRelation(snapshot, std::move(relation), nodes, edges, limits);
        }
    }

    snapshot.nodeCount = nodes.size();
    snapshot.edgeCount = edges.size();
    snapshot.executableIdentityOmitted = executableIdentity.truncated;
    return snapshot;
}

std::string persistenceCoherenceRelationSignature(const PersistenceCoherenceRelation& relation) {
    std::vector<std::string> mappedObjects;
    for (const auto& object : relation.mappedObjects) mappedObjects.push_back(fileObjectIdentityLabel(object));
    return canonicalFrame({
        "persistence-coherence-signature-v2", persistenceCoherenceStateName(relation.state),
        relation.unitPath, relation.declaredExecutable, std::to_string(relation.pid),
        std::to_string(relation.startTimeTicks), relation.processExecutable,
        canonicalFrame(mappedObjects),
        relation.targetObjectObserved ? fileObjectIdentityLabel(relation.targetObject) :
            (relation.targetMissing ? "missing" : "unavailable"), relation.reason
    });
}

} // namespace rescue
