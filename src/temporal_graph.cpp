#include "rescue/temporal_graph.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <sstream>

namespace rescue {
namespace {

std::string processNodeId(int pid, std::uint64_t startTimeTicks) {
    return "process:" + std::to_string(pid) + ':' + std::to_string(startTimeTicks);
}

std::string pathNodeId(const std::string& path) {
    return "path:" + path;
}

std::string objectNodeId(const std::string& object) {
    return "object:" + object;
}

std::string edgeId(const char* prefix, const std::string& from, const std::string& to) {
    return std::string(prefix) + ':' + from + "->" + to;
}

ExecutableObjectSeamState seamStateFromIdentity(ExecutableIdentityState state) {
    switch (state) {
        case ExecutableIdentityState::Coherent:
            return ExecutableObjectSeamState::Coherent;
        case ExecutableIdentityState::PathReplaced:
            return ExecutableObjectSeamState::ObjectDivergence;
        case ExecutableIdentityState::PathMissing:
            return ExecutableObjectSeamState::PathMissing;
        case ExecutableIdentityState::MappingConflict:
            return ExecutableObjectSeamState::MappingConflict;
        case ExecutableIdentityState::Indeterminate:
            return ExecutableObjectSeamState::Indeterminate;
    }
    return ExecutableObjectSeamState::Indeterminate;
}

void countState(TemporalConsistencyGraphSnapshot& graph, ExecutableObjectSeamState state) {
    switch (state) {
        case ExecutableObjectSeamState::Coherent:
            ++graph.coherent;
            break;
        case ExecutableObjectSeamState::ObjectDivergence:
            ++graph.objectDivergence;
            ++graph.positiveSeams;
            break;
        case ExecutableObjectSeamState::PathMissing:
            ++graph.pathMissing;
            ++graph.positiveSeams;
            break;
        case ExecutableObjectSeamState::MappingConflict:
            ++graph.mappingConflict;
            ++graph.positiveSeams;
            break;
        case ExecutableObjectSeamState::Indeterminate:
            ++graph.indeterminate;
            break;
    }
}

bool addNode(TemporalConsistencyGraphSnapshot& graph,
             TemporalGraphNode node,
             const TemporalConsistencyGraphLimits& limits) {
    if (graph.nodes.find(node.id) != graph.nodes.end()) return true;
    if (graph.nodes.size() >= limits.maximumNodes) return false;
    graph.nodes.emplace(node.id, std::move(node));
    return true;
}

bool addEdge(TemporalConsistencyGraphSnapshot& graph,
             TemporalGraphEdge edge,
             const TemporalConsistencyGraphLimits& limits) {
    if (graph.edges.size() >= limits.maximumEdges) return false;
    graph.edges.push_back(std::move(edge));
    return true;
}

std::vector<std::string> mappedObjectLabels(const ExecutableIdentityWitness& witness) {
    std::vector<std::string> labels;
    labels.reserve(witness.mappingObjects.size() + 1U);
    for (const auto& object : witness.mappingObjects) {
        labels.push_back(fileObjectIdentityLabel(object));
    }
    if (labels.empty() && witness.mappingObjectObserved) {
        labels.push_back(fileObjectIdentityLabel(witness.mappingObject));
    }
    std::sort(labels.begin(), labels.end());
    labels.erase(std::unique(labels.begin(), labels.end()), labels.end());
    return labels;
}

} // namespace

const char* temporalGraphNodeKindName(TemporalGraphNodeKind kind) {
    switch (kind) {
        case TemporalGraphNodeKind::ProcessIdentity: return "process-identity";
        case TemporalGraphNodeKind::ExecutablePath: return "executable-path";
        case TemporalGraphNodeKind::ExecutableObject: return "executable-object";
    }
    return "process-identity";
}

const char* temporalGraphEdgeKindName(TemporalGraphEdgeKind kind) {
    switch (kind) {
        case TemporalGraphEdgeKind::ReportsExecutablePath: return "reports-executable-path";
        case TemporalGraphEdgeKind::MapsExecutableObject: return "maps-executable-object";
        case TemporalGraphEdgeKind::PathCurrentlyNamesObject: return "path-currently-names-object";
    }
    return "reports-executable-path";
}

const char* executableObjectSeamStateName(ExecutableObjectSeamState state) {
    switch (state) {
        case ExecutableObjectSeamState::Coherent: return "coherent";
        case ExecutableObjectSeamState::ObjectDivergence: return "object-divergence";
        case ExecutableObjectSeamState::PathMissing: return "path-missing";
        case ExecutableObjectSeamState::MappingConflict: return "mapping-conflict";
        case ExecutableObjectSeamState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

bool executableObjectSeamIsPositive(ExecutableObjectSeamState state) {
    return state == ExecutableObjectSeamState::ObjectDivergence ||
           state == ExecutableObjectSeamState::PathMissing ||
           state == ExecutableObjectSeamState::MappingConflict;
}

const char* temporalSeamTransitionName(TemporalSeamTransition transition) {
    switch (transition) {
        case TemporalSeamTransition::None: return "none";
        case TemporalSeamTransition::EnteredSeam: return "entered-seam";
        case TemporalSeamTransition::ChangedSeam: return "changed-seam";
        case TemporalSeamTransition::ResolvedSeam: return "resolved-seam";
        case TemporalSeamTransition::SeamBecameIndeterminate:
            return "seam-became-indeterminate";
    }
    return "none";
}

TemporalSeamTransition classifyTemporalSeamTransition(
    ExecutableObjectSeamState previous,
    ExecutableObjectSeamState current,
    bool relationshipChanged) {
    const bool previousPositive = executableObjectSeamIsPositive(previous);
    const bool currentPositive = executableObjectSeamIsPositive(current);
    if (!previousPositive && currentPositive) return TemporalSeamTransition::EnteredSeam;
    if (previousPositive && currentPositive &&
        (previous != current || relationshipChanged)) {
        return TemporalSeamTransition::ChangedSeam;
    }
    if (previousPositive && current == ExecutableObjectSeamState::Coherent) {
        return TemporalSeamTransition::ResolvedSeam;
    }
    if (previousPositive && current == ExecutableObjectSeamState::Indeterminate) {
        return TemporalSeamTransition::SeamBecameIndeterminate;
    }
    return TemporalSeamTransition::None;
}

TemporalConsistencyGraphSnapshot buildTemporalConsistencyGraph(
    const ExecutableIdentitySnapshot& identity,
    const TemporalConsistencyGraphLimits& limits) {
    TemporalConsistencyGraphSnapshot graph;
    std::size_t handled = 0U;
    for (const auto& entry : identity.witnesses) {
        if (handled >= limits.maximumIdentities) {
            ++graph.boundedOmitted;
            continue;
        }
        ++handled;
        const ExecutableIdentityWitness& witness = entry.second;
        ExecutableObjectSeam seam;
        seam.key = entry.first;
        seam.pid = witness.pid;
        seam.startTimeTicks = witness.startTimeTicks;
        seam.processName = witness.processName;
        seam.executablePath = witness.executablePath;
        seam.state = seamStateFromIdentity(witness.state);
        seam.reason = witness.reason;
        seam.mappedObjects = mappedObjectLabels(witness);
        if (witness.currentPathObserved) {
            seam.currentPathObject = fileObjectIdentityLabel(witness.currentPathObject);
        } else if (witness.currentPathMissing) {
            seam.currentPathMissing = true;
            seam.currentPathObject = "missing";
        } else {
            seam.currentPathObject = "unavailable";
        }

        const std::size_t requiredNodes = 1U +
            (seam.executablePath.empty() ? 0U : 1U) + seam.mappedObjects.size() +
            (witness.currentPathObserved ? 1U : 0U);
        const std::size_t requiredEdges =
            (seam.executablePath.empty() ? 0U : 1U) + seam.mappedObjects.size() +
            (witness.currentPathObserved && !seam.executablePath.empty() ? 1U : 0U);
        if (graph.nodes.size() + requiredNodes > limits.maximumNodes ||
            graph.edges.size() + requiredEdges > limits.maximumEdges) {
            ++graph.boundedOmitted;
            continue;
        }

        const std::string processId = processNodeId(witness.pid, witness.startTimeTicks);
        (void)addNode(graph,
            {processId, TemporalGraphNodeKind::ProcessIdentity,
             "PID " + std::to_string(witness.pid) + " / start " +
                 std::to_string(witness.startTimeTicks),
             "exact-process-identity"}, limits);

        std::string pathId;
        if (!seam.executablePath.empty()) {
            pathId = pathNodeId(seam.executablePath);
            (void)addNode(graph,
                {pathId, TemporalGraphNodeKind::ExecutablePath,
                 seam.executablePath, "collector-proc-exe-target"}, limits);
            (void)addEdge(graph,
                {edgeId("reports-path", processId, pathId),
                 TemporalGraphEdgeKind::ReportsExecutablePath,
                 processId, pathId, "collector-/proc/<pid>/exe",
                 "corroborating_procfs"}, limits);
        }

        for (const auto& object : seam.mappedObjects) {
            const std::string objectId = objectNodeId(object);
            (void)addNode(graph,
                {objectId, TemporalGraphNodeKind::ExecutableObject,
                 object, "collector-proc-maps-device-inode"}, limits);
            (void)addEdge(graph,
                {edgeId("maps-object", processId, objectId),
                 TemporalGraphEdgeKind::MapsExecutableObject,
                 processId, objectId, "collector-/proc/<pid>/maps",
                 "corroborating_procfs"}, limits);
        }

        if (witness.currentPathObserved && !pathId.empty()) {
            const std::string currentId = objectNodeId(seam.currentPathObject);
            (void)addNode(graph,
                {currentId, TemporalGraphNodeKind::ExecutableObject,
                 seam.currentPathObject, "unprivileged-filesystem-stat"}, limits);
            (void)addEdge(graph,
                {edgeId("path-names", pathId, currentId),
                 TemporalGraphEdgeKind::PathCurrentlyNamesObject,
                 pathId, currentId, "unprivileged-stat(2)",
                 "separate-filesystem-state-view"}, limits);
        }

        ++graph.identitiesEvaluated;
        countState(graph, seam.state);
        graph.seams.emplace(seam.key, std::move(seam));
    }
    graph.boundedOmitted += identity.truncated;
    return graph;
}

std::string executableObjectSeamSignature(const ExecutableObjectSeam& seam) {
    return canonicalFrame({
        "executable-object-seam-signature-v2", executableObjectSeamStateName(seam.state),
        seam.executablePath, canonicalFrame(seam.mappedObjects), seam.currentPathObject, seam.reason
    });
}

} // namespace rescue
