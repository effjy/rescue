#pragma once

#include "rescue/executable_identity.hpp"
#include "rescue/executable_memory_provenance.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kExecutionProvenanceEpochSchemaVersion = 2U;
inline constexpr const char* kExecutionProvenanceEpochModel =
    "execution-provenance-epoch-v1";
inline constexpr const char* kExactPrincipalProvenanceEpochInvariant =
    "exact-principal-provenance-epoch-v1";
inline constexpr std::uint32_t kExactPrincipalProvenanceEpochInvariantVersion = 1U;
inline constexpr std::uint32_t kExecutionProvenanceEpochRelationCheckpointSchemaVersion = 1U;
inline constexpr const char* kExecutionProvenanceEpochRelationCheckpointWitness =
    "execution-provenance-epoch-relation-checkpoint-v1";

enum class ExecutionProvenanceEpochState {
    Bound,
    Degraded,
    Indeterminate
};

const char* executionProvenanceEpochStateName(ExecutionProvenanceEpochState state);

enum class ExecutionProvenanceCondition {
    Coherent,
    Divergent,
    Indeterminate
};

const char* executionProvenanceConditionName(ExecutionProvenanceCondition condition);

enum class ExecutionProvenanceEpochTransition {
    None,
    EpochAdvanced,
    BecameDegraded,
    CoverageRestored,
    BecameIndeterminate,
    Reestablished
};

const char* executionProvenanceEpochTransitionName(
    ExecutionProvenanceEpochTransition transition);

struct ExecutionProvenanceEpochCandidate {
    std::string key;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    int uid{-1};
    int tracerPid{0};
    std::string processName;
    std::string executable;
    std::string cgroup;
    std::string networkNamespace;
    std::string bootId;
    ExecutableIdentityState executableIdentityState{ExecutableIdentityState::Indeterminate};
    std::string executableIdentitySignature;
    bool memoryRelationObserved{false};
    ExecutableMemoryProvenanceState memoryProvenanceState{
        ExecutableMemoryProvenanceState::Indeterminate};
    std::string memoryProvenanceSignature;
    bool memoryCoverageComplete{false};
    bool globalMemoryInventoryComplete{false};
    bool contextCoverageComplete{false};
    ExecutionProvenanceEpochState state{ExecutionProvenanceEpochState::Indeterminate};
    ExecutionProvenanceCondition condition{ExecutionProvenanceCondition::Indeterminate};
    std::string reason;
    std::string fingerprint;
    std::string identityWitness{"exact-pid-start+executable-identity-v1"};
    std::string memoryWitness{"executable-memory-provenance-continuity-v1"};
    std::string contextWitness{"collector-/proc-status+cgroup+netns"};
    std::string epochInterpretation{"observer_version_not_complete_process_history"};
    std::string authorizationInterpretation{"binding_primitive_not_authorization"};
};

struct ExecutionProvenanceEpochLimits {
    std::size_t maximumRelations{4096U};
};

struct ExecutionProvenanceEpochCandidateSnapshot {
    std::size_t processesConsidered{0U};
    std::size_t relationsEvaluated{0U};
    std::size_t bound{0U};
    std::size_t degraded{0U};
    std::size_t indeterminate{0U};
    std::size_t divergent{0U};
    std::size_t memoryRelationsObserved{0U};
    std::size_t boundedOmitted{0U};
    std::map<std::string, ExecutionProvenanceEpochCandidate> relations;
};

struct ExecutionProvenanceEpochRecord {
    std::uint64_t epochId{0U};
    std::uint64_t revision{0U};
    bool changedPreviously{false};
    std::uint64_t observerStartSequence{0U};
    ExecutionProvenanceEpochCandidate candidate;
};

struct ExecutionProvenanceEpochTransitionRecord {
    std::string key;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t previousEpochId{0U};
    std::uint64_t epochId{0U};
    std::uint64_t revision{0U};
    ExecutionProvenanceEpochTransition transition{ExecutionProvenanceEpochTransition::None};
    std::string changedComponents;
};

struct ExecutionProvenanceEpochSnapshot {
    std::uint32_t schemaVersion{kExecutionProvenanceEpochSchemaVersion};
    std::string model{kExecutionProvenanceEpochModel};
    std::string invariant{kExactPrincipalProvenanceEpochInvariant};
    std::size_t relationsEvaluated{0U};
    std::size_t bound{0U};
    std::size_t degraded{0U};
    std::size_t indeterminate{0U};
    std::size_t divergent{0U};
    std::size_t revisedRelations{0U};
    std::size_t relationsEnded{0U};
    std::size_t boundedOmitted{0U};
    std::uint64_t nextEpochId{1U};
    std::map<std::string, ExecutionProvenanceEpochRecord> relations;
    std::vector<ExecutionProvenanceEpochTransitionRecord> transitions;
};

ExecutionProvenanceEpochCandidateSnapshot buildExecutionProvenanceEpochCandidates(
    const std::map<int, ProcessInfo>& processes,
    const ExecutableIdentitySnapshot& executableIdentity,
    const ExecutableMemoryProvenanceSnapshot& memoryProvenance,
    const std::string& bootId,
    const ExecutionProvenanceEpochLimits& limits = {});

ExecutionProvenanceEpochTransition classifyExecutionProvenanceEpochTransition(
    ExecutionProvenanceEpochState previous,
    ExecutionProvenanceEpochState current,
    bool fingerprintChanged);

std::string executionProvenanceEpochChangedComponents(
    const ExecutionProvenanceEpochCandidate& previous,
    const ExecutionProvenanceEpochCandidate& current);

ExecutionProvenanceEpochSnapshot advanceExecutionProvenanceEpochs(
    const ExecutionProvenanceEpochCandidateSnapshot& current,
    std::map<std::string, ExecutionProvenanceEpochRecord>& history,
    std::uint64_t& nextEpochId,
    std::uint64_t observerBoundarySequence = 0U);

} // namespace rescue
