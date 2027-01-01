#pragma once

#include "rescue/executable_identity.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

constexpr std::uint32_t kPersistenceTransitionCoherenceSchemaVersion = 1U;
constexpr const char* kPersistenceTransitionCoherenceModel =
    "persistence-transition-coherence-v1";
constexpr const char* kSystemdServiceExecCoherenceInvariant =
    "systemd-service-exec-coherence-v1";
constexpr std::uint32_t kSystemdServiceExecCoherenceInvariantVersion = 1U;

struct PersistenceCoherenceLimits {
    std::size_t maximumUnits{2048U};
    std::size_t maximumRelations{4096U};
    std::size_t maximumNodes{16384U};
    std::size_t maximumEdges{16384U};
    std::size_t maximumProcessesPerUnit{256U};
    std::size_t maximumUnitFileBytes{256U * 1024U};
};

struct SystemdServiceDeclaration {
    std::string unitName;
    std::string sourcePath;
    std::string declaredExecutable;
    bool supported{false};
    std::string reason;
    bool dropInsPresent{false};
    bool targetObjectObserved{false};
    bool targetMissing{false};
    FileObjectIdentity targetObject;
};

struct SystemdServiceDeclarationSnapshot {
    std::size_t unitsConsidered{0U};
    std::size_t supported{0U};
    std::size_t unsupported{0U};
    std::size_t truncated{0U};
    std::size_t unreadableRoots{0U};
    bool precedenceVisibilityComplete{true};
    std::map<std::string, SystemdServiceDeclaration> declarations;
};

enum class PersistenceCoherenceState {
    Coherent,
    TargetObjectDivergence,
    TargetMissing,
    MappingConflict,
    NoRunningTarget,
    UnsupportedDeclaration,
    Indeterminate
};

const char* persistenceCoherenceStateName(PersistenceCoherenceState state);
bool persistenceCoherenceStateIsPositive(PersistenceCoherenceState state);

enum class PersistenceCoherenceTransition {
    None,
    EnteredSeam,
    ChangedSeam,
    ResolvedSeam,
    SeamBecameIndeterminate,
    SeamRelationEnded
};

const char* persistenceCoherenceTransitionName(PersistenceCoherenceTransition transition);
PersistenceCoherenceTransition classifyPersistenceCoherenceTransition(
    PersistenceCoherenceState previous,
    PersistenceCoherenceState current,
    bool relationshipChanged);

struct PersistenceCoherenceRelation {
    std::string key;
    std::string unitName;
    std::string unitPath;
    std::string declaredExecutable;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::string processName;
    std::string processExecutable;
    std::string cgroup;
    PersistenceCoherenceState state{PersistenceCoherenceState::Indeterminate};
    std::string reason;
    bool targetObjectObserved{false};
    bool targetMissing{false};
    FileObjectIdentity targetObject;
    std::vector<FileObjectIdentity> mappedObjects;
    std::string declarationWitness{"unprivileged-systemd-unit-file-parse"};
    std::string targetObjectWitness{"unprivileged-filesystem-stat"};
    std::string runtimeWitness{"collector-/proc/<pid>/cgroup"};
    std::string executableWitness{"executable-identity-v1"};
    std::string interpretation{"coherence_evidence_not_causal_attribution"};
    bool writerIdentityTrusted{false};
};

struct PersistenceTransitionCoherenceSnapshot {
    std::size_t declarationsConsidered{0U};
    std::size_t declarationsSupported{0U};
    std::size_t declarationsUnsupported{0U};
    std::size_t runtimeMatched{0U};
    std::size_t coherent{0U};
    std::size_t targetObjectDivergence{0U};
    std::size_t targetMissing{0U};
    std::size_t mappingConflict{0U};
    std::size_t noRunningTarget{0U};
    std::size_t unsupportedDeclaration{0U};
    std::size_t indeterminate{0U};
    std::size_t positiveSeams{0U};
    std::size_t boundedOmitted{0U};
    std::size_t executableIdentityOmitted{0U};
    std::size_t nodeCount{0U};
    std::size_t edgeCount{0U};
    bool precedenceVisibilityComplete{true};
    std::map<std::string, PersistenceCoherenceRelation> relations;
};

std::vector<std::string> defaultSystemdServiceRoots();
SystemdServiceDeclarationSnapshot scanSystemdServiceDeclarations(
    const std::vector<std::string>& roots = defaultSystemdServiceRoots(),
    const PersistenceCoherenceLimits& limits = {});

PersistenceTransitionCoherenceSnapshot buildPersistenceTransitionCoherence(
    const SystemdServiceDeclarationSnapshot& declarations,
    const std::map<int, ProcessInfo>& processes,
    const ExecutableIdentitySnapshot& executableIdentity,
    const PersistenceCoherenceLimits& limits = {});

std::string persistenceCoherenceRelationSignature(const PersistenceCoherenceRelation& relation);

} // namespace rescue
