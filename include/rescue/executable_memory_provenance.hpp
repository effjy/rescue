#pragma once

#include "rescue/executable_identity.hpp"
#include "rescue/memory_maps.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kExecutableMemoryProvenanceSchemaVersion = 1U;
inline constexpr const char* kExecutableMemoryProvenanceModel =
    "executable-memory-provenance-continuity-v1";
inline constexpr const char* kSuspiciousExecutableMemoryPrincipalInvariant =
    "suspicious-executable-memory-principal-coherence-v1";
inline constexpr std::uint32_t kSuspiciousExecutableMemoryPrincipalInvariantVersion = 1U;

enum class ExecutableMemoryProvenanceState {
    Coherent,
    PrincipalDivergence,
    Indeterminate
};

const char* executableMemoryProvenanceStateName(ExecutableMemoryProvenanceState state);
bool executableMemoryProvenanceStateIsPositive(ExecutableMemoryProvenanceState state);

enum class ExecutableMemoryProvenanceTransition {
    None,
    ContextChanged,
    EnteredPrincipalDivergence,
    PrincipalDivergenceChanged,
    PrincipalDivergenceResolved,
    BecameIndeterminate,
    RelationEnded
};

const char* executableMemoryProvenanceTransitionName(
    ExecutableMemoryProvenanceTransition transition);
ExecutableMemoryProvenanceTransition classifyExecutableMemoryProvenanceTransition(
    ExecutableMemoryProvenanceState previous,
    ExecutableMemoryProvenanceState current,
    bool signatureChanged);

struct ExecutableMemoryProvenanceRelation {
    std::string key;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::string processName;
    std::string executable;
    std::size_t suspiciousMappings{0U};
    std::size_t nonJitWritableExecutable{0U};
    std::size_t deletedExecutable{0U};
    std::size_t memfdExecutable{0U};
    bool libffiLoaded{false};
    bool glibFamilyLoaded{false};
    bool pythonRuntime{false};
    bool plausibleFfiTrampolineContext{false};
    ExecutableIdentityState executableIdentityState{ExecutableIdentityState::Indeterminate};
    ExecutableMemoryProvenanceState state{ExecutableMemoryProvenanceState::Indeterminate};
    std::string reason;
    std::vector<std::string> mappingIdentities;
    std::string memoryWitness{"collector-/proc/<pid>/maps"};
    std::string principalWitness{"executable-identity-v1"};
    std::string runtimeContextInterpretation{"context_only_not_allocation_origin_proof"};
    std::string interpretation{"provenance_coherence_evidence_not_benignity_verdict"};
};

struct ExecutableMemoryProvenanceLimits {
    std::size_t maximumRelations{4096U};
    std::size_t maximumMappingsPerRelation{512U};
    std::size_t maximumMappings{16384U};
};

struct ExecutableMemoryProvenanceSnapshot {
    std::uint32_t schemaVersion{kExecutableMemoryProvenanceSchemaVersion};
    std::string model{kExecutableMemoryProvenanceModel};
    std::string invariant{kSuspiciousExecutableMemoryPrincipalInvariant};
    std::size_t mappingsConsidered{0U};
    std::size_t suspiciousMappings{0U};
    std::size_t expectedJitExcluded{0U};
    std::size_t relationsEvaluated{0U};
    std::size_t coherent{0U};
    std::size_t principalDivergence{0U};
    std::size_t indeterminate{0U};
    std::size_t plausibleFfiContext{0U};
    std::size_t boundedOmitted{0U};
    bool memoryCoverageComplete{false};
    std::map<std::string, ExecutableMemoryProvenanceRelation> relations;
};

ExecutableMemoryProvenanceSnapshot buildExecutableMemoryProvenanceContinuity(
    const MemoryMapSnapshot& memoryMaps,
    const std::map<int, ProcessInfo>& processes,
    const ExecutableIdentitySnapshot& executableIdentity,
    const ExecutableMemoryProvenanceLimits& limits = {});

std::string executableMemoryProvenanceRelationSignature(
    const ExecutableMemoryProvenanceRelation& relation);

} // namespace rescue
