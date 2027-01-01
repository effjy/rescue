#pragma once

#include "rescue/executable_identity.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kTemporalConsistencyGraphSchemaVersion = 1U;
inline constexpr std::uint32_t kExecutableObjectSeamInvariantVersion = 1U;
inline constexpr const char* kTemporalConsistencyGraphModel =
    "temporal-consistency-graph-v1";
inline constexpr const char* kExecutableObjectSeamInvariant =
    "executable-object-seam-v1";

enum class TemporalGraphNodeKind {
    ProcessIdentity,
    ExecutablePath,
    ExecutableObject
};

const char* temporalGraphNodeKindName(TemporalGraphNodeKind kind);

enum class TemporalGraphEdgeKind {
    ReportsExecutablePath,
    MapsExecutableObject,
    PathCurrentlyNamesObject
};

const char* temporalGraphEdgeKindName(TemporalGraphEdgeKind kind);

enum class ExecutableObjectSeamState {
    Coherent,
    ObjectDivergence,
    PathMissing,
    MappingConflict,
    Indeterminate
};

const char* executableObjectSeamStateName(ExecutableObjectSeamState state);
bool executableObjectSeamIsPositive(ExecutableObjectSeamState state);

enum class TemporalSeamTransition {
    None,
    EnteredSeam,
    ChangedSeam,
    ResolvedSeam,
    SeamBecameIndeterminate
};

const char* temporalSeamTransitionName(TemporalSeamTransition transition);
TemporalSeamTransition classifyTemporalSeamTransition(
    ExecutableObjectSeamState previous,
    ExecutableObjectSeamState current,
    bool relationshipChanged = false);

struct TemporalGraphNode {
    std::string id;
    TemporalGraphNodeKind kind{TemporalGraphNodeKind::ProcessIdentity};
    std::string label;
    std::string provenance;
};

struct TemporalGraphEdge {
    std::string id;
    TemporalGraphEdgeKind kind{TemporalGraphEdgeKind::ReportsExecutablePath};
    std::string from;
    std::string to;
    std::string provenance;
    std::string witnessRelationship;
};

struct ExecutableObjectSeam {
    std::string key;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::string processName;
    std::string executablePath;
    ExecutableObjectSeamState state{ExecutableObjectSeamState::Indeterminate};
    std::string reason;
    std::vector<std::string> mappedObjects;
    std::string currentPathObject;
    bool currentPathMissing{false};
    std::string procfsWitnessRelationship{"corroborating_not_independent"};
    std::string interpretation{"consistency_evidence_not_verdict"};
};

struct TemporalConsistencyGraphLimits {
    std::size_t maximumIdentities{4096U};
    std::size_t maximumNodes{16384U};
    std::size_t maximumEdges{16384U};
};

struct TemporalConsistencyGraphSnapshot {
    std::uint32_t schemaVersion{kTemporalConsistencyGraphSchemaVersion};
    std::string model{kTemporalConsistencyGraphModel};
    std::string invariant{kExecutableObjectSeamInvariant};
    std::size_t identitiesEvaluated{0U};
    std::size_t coherent{0U};
    std::size_t objectDivergence{0U};
    std::size_t pathMissing{0U};
    std::size_t mappingConflict{0U};
    std::size_t indeterminate{0U};
    std::size_t positiveSeams{0U};
    std::size_t boundedOmitted{0U};
    std::map<std::string, TemporalGraphNode> nodes;
    std::vector<TemporalGraphEdge> edges;
    std::map<std::string, ExecutableObjectSeam> seams;
};

TemporalConsistencyGraphSnapshot buildTemporalConsistencyGraph(
    const ExecutableIdentitySnapshot& identity,
    const TemporalConsistencyGraphLimits& limits = TemporalConsistencyGraphLimits{});

std::string executableObjectSeamSignature(const ExecutableObjectSeam& seam);

} // namespace rescue
