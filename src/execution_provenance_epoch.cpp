#include "rescue/execution_provenance_epoch.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <limits>
#include <sstream>
#include <utility>

namespace rescue {
namespace {

bool executableDivergent(ExecutableIdentityState state) {
    return state == ExecutableIdentityState::PathReplaced ||
           state == ExecutableIdentityState::PathMissing ||
           state == ExecutableIdentityState::MappingConflict;
}

void countCandidate(ExecutionProvenanceEpochCandidateSnapshot& snapshot,
                    const ExecutionProvenanceEpochCandidate& candidate) {
    switch (candidate.state) {
        case ExecutionProvenanceEpochState::Bound: ++snapshot.bound; break;
        case ExecutionProvenanceEpochState::Degraded: ++snapshot.degraded; break;
        case ExecutionProvenanceEpochState::Indeterminate: ++snapshot.indeterminate; break;
    }
    if (candidate.condition == ExecutionProvenanceCondition::Divergent) {
        ++snapshot.divergent;
    }
    if (candidate.memoryRelationObserved) ++snapshot.memoryRelationsObserved;
}

std::string candidateFingerprint(const ExecutionProvenanceEpochCandidate& candidate) {
    return canonicalFrame({
        "execution-provenance-epoch-fingerprint-v2", executionProvenanceEpochStateName(candidate.state),
        executionProvenanceConditionName(candidate.condition), candidate.bootId,
        std::to_string(candidate.pid), std::to_string(candidate.startTimeTicks),
        std::to_string(candidate.uid), std::to_string(candidate.tracerPid), candidate.cgroup,
        candidate.networkNamespace, candidate.executableIdentitySignature,
        candidate.memoryRelationObserved ? "1" : "0",
        candidate.memoryRelationObserved ? candidate.memoryProvenanceSignature : std::string{},
        candidate.memoryCoverageComplete ? "1" : "0",
        candidate.contextCoverageComplete ? "1" : "0"
    });
}

std::uint64_t allocateEpoch(std::uint64_t& nextEpochId) {
    if (nextEpochId == 0U || nextEpochId == std::numeric_limits<std::uint64_t>::max()) {
        return 0U;
    }
    const std::uint64_t allocated = nextEpochId;
    ++nextEpochId;
    return allocated;
}

void appendChanged(std::vector<std::string>& components, bool changed,
                   const char* label) {
    if (changed) components.emplace_back(label);
}

} // namespace

const char* executionProvenanceEpochStateName(ExecutionProvenanceEpochState state) {
    switch (state) {
        case ExecutionProvenanceEpochState::Bound: return "bound";
        case ExecutionProvenanceEpochState::Degraded: return "degraded";
        case ExecutionProvenanceEpochState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* executionProvenanceConditionName(ExecutionProvenanceCondition condition) {
    switch (condition) {
        case ExecutionProvenanceCondition::Coherent: return "coherent";
        case ExecutionProvenanceCondition::Divergent: return "divergent";
        case ExecutionProvenanceCondition::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* executionProvenanceEpochTransitionName(
    ExecutionProvenanceEpochTransition transition) {
    switch (transition) {
        case ExecutionProvenanceEpochTransition::None: return "none";
        case ExecutionProvenanceEpochTransition::EpochAdvanced: return "epoch-advanced";
        case ExecutionProvenanceEpochTransition::BecameDegraded: return "became-degraded";
        case ExecutionProvenanceEpochTransition::CoverageRestored: return "coverage-restored";
        case ExecutionProvenanceEpochTransition::BecameIndeterminate:
            return "became-indeterminate";
        case ExecutionProvenanceEpochTransition::Reestablished: return "reestablished";
    }
    return "none";
}

ExecutionProvenanceEpochCandidateSnapshot buildExecutionProvenanceEpochCandidates(
    const std::map<int, ProcessInfo>& processes,
    const ExecutableIdentitySnapshot& executableIdentity,
    const ExecutableMemoryProvenanceSnapshot& memoryProvenance,
    const std::string& bootId,
    const ExecutionProvenanceEpochLimits& limits) {
    ExecutionProvenanceEpochCandidateSnapshot result;
    result.processesConsidered = processes.size();

    for (const auto& [pid, process] : processes) {
        (void)pid;
        if (result.relations.size() >= limits.maximumRelations) {
            ++result.boundedOmitted;
            continue;
        }
        if (process.pid <= 0 || process.startTimeTicks == 0U) {
            ++result.boundedOmitted;
            continue;
        }

        ExecutionProvenanceEpochCandidate candidate;
        candidate.key = executableIdentityKey(process.pid, process.startTimeTicks);
        candidate.pid = process.pid;
        candidate.startTimeTicks = process.startTimeTicks;
        candidate.uid = process.uid;
        candidate.tracerPid = process.tracerPid;
        candidate.processName = process.name;
        candidate.executable = process.exe;
        candidate.cgroup = process.cgroup;
        candidate.networkNamespace = process.netNamespace;
        candidate.bootId = bootId;
        // Epoch memory coverage is relation-local.  Global executable-memory
        // inventory completeness is useful checkpoint context, but unrelated
        // /proc churn must not rotate every exact principal.  When no
        // suspicious memory relation is retained, no absence claim is made;
        // when one is retained, its own provenance state carries evaluability.
        candidate.globalMemoryInventoryComplete = memoryProvenance.memoryCoverageComplete;
        candidate.memoryCoverageComplete = true;
        candidate.contextCoverageComplete = process.uid >= 0 &&
            !process.cgroup.empty() && !process.netNamespace.empty();

        const auto identity = executableIdentity.witnesses.find(candidate.key);
        if (identity != executableIdentity.witnesses.end()) {
            candidate.executableIdentityState = identity->second.state;
            candidate.executableIdentitySignature = executableIdentitySignature(identity->second);
        }
        const auto memory = memoryProvenance.relations.find(candidate.key);
        if (memory != memoryProvenance.relations.end()) {
            candidate.memoryRelationObserved = true;
            candidate.memoryProvenanceState = memory->second.state;
            candidate.memoryProvenanceSignature =
                executableMemoryProvenanceRelationSignature(memory->second);
            candidate.memoryCoverageComplete =
                memory->second.state != ExecutableMemoryProvenanceState::Indeterminate;
        }

        if (candidate.bootId.empty()) {
            candidate.state = ExecutionProvenanceEpochState::Indeterminate;
            candidate.condition = ExecutionProvenanceCondition::Indeterminate;
            candidate.reason = "boot identity is unavailable; a boot-scoped provenance epoch cannot be bound";
        } else if (process.uid < 0) {
            candidate.state = ExecutionProvenanceEpochState::Indeterminate;
            candidate.condition = ExecutionProvenanceCondition::Indeterminate;
            candidate.reason = "exact process identity is observed but UID context is unavailable";
        } else if (identity == executableIdentity.witnesses.end() ||
                   identity->second.state == ExecutableIdentityState::Indeterminate) {
            candidate.state = ExecutionProvenanceEpochState::Indeterminate;
            candidate.condition = ExecutionProvenanceCondition::Indeterminate;
            candidate.reason = identity == executableIdentity.witnesses.end()
                ? "exact process identity lacks an executable-object continuity witness"
                : "executable-object continuity is indeterminate: " + identity->second.reason;
        } else if (candidate.memoryRelationObserved &&
                   candidate.memoryProvenanceState ==
                       ExecutableMemoryProvenanceState::Indeterminate) {
            candidate.state = ExecutionProvenanceEpochState::Indeterminate;
            candidate.condition = ExecutionProvenanceCondition::Indeterminate;
            candidate.reason = "observed suspicious executable-memory provenance is indeterminate";
        } else {
            const bool divergent = executableDivergent(candidate.executableIdentityState) ||
                (candidate.memoryRelationObserved &&
                 candidate.memoryProvenanceState ==
                     ExecutableMemoryProvenanceState::PrincipalDivergence);
            candidate.condition = divergent ? ExecutionProvenanceCondition::Divergent
                                            : ExecutionProvenanceCondition::Coherent;
            if (!candidate.contextCoverageComplete) {
                candidate.state = ExecutionProvenanceEpochState::Degraded;
                candidate.reason =
                    "observable principal facts are versioned, but process security-context coverage is degraded; no complete security-context claim is made";
            } else {
                candidate.state = ExecutionProvenanceEpochState::Bound;
                candidate.reason =
                    "boot-scoped exact process identity, executable-object state, locally evaluable observed memory-provenance state, and process security context are versioned into a current provenance epoch; global memory-inventory completeness is context only and this is not authorization, a memory-absence claim, or a complete process history";
            }
        }
        candidate.fingerprint = candidateFingerprint(candidate);
        ++result.relationsEvaluated;
        countCandidate(result, candidate);
        result.relations.emplace(candidate.key, std::move(candidate));
    }
    return result;
}

ExecutionProvenanceEpochTransition classifyExecutionProvenanceEpochTransition(
    ExecutionProvenanceEpochState previous,
    ExecutionProvenanceEpochState current,
    bool fingerprintChanged) {
    if (!fingerprintChanged) return ExecutionProvenanceEpochTransition::None;
    if (previous != ExecutionProvenanceEpochState::Indeterminate &&
        current == ExecutionProvenanceEpochState::Indeterminate) {
        return ExecutionProvenanceEpochTransition::BecameIndeterminate;
    }
    if (previous == ExecutionProvenanceEpochState::Indeterminate &&
        current != ExecutionProvenanceEpochState::Indeterminate) {
        return ExecutionProvenanceEpochTransition::Reestablished;
    }
    if (previous == ExecutionProvenanceEpochState::Bound &&
        current == ExecutionProvenanceEpochState::Degraded) {
        return ExecutionProvenanceEpochTransition::BecameDegraded;
    }
    if (previous == ExecutionProvenanceEpochState::Degraded &&
        current == ExecutionProvenanceEpochState::Bound) {
        return ExecutionProvenanceEpochTransition::CoverageRestored;
    }
    return ExecutionProvenanceEpochTransition::EpochAdvanced;
}

std::string executionProvenanceEpochChangedComponents(
    const ExecutionProvenanceEpochCandidate& previous,
    const ExecutionProvenanceEpochCandidate& current) {
    std::vector<std::string> components;
    appendChanged(components, previous.state != current.state, "epoch-state");
    appendChanged(components, previous.condition != current.condition, "provenance-condition");
    appendChanged(components, previous.bootId != current.bootId, "boot-id");
    appendChanged(components, previous.uid != current.uid, "uid");
    appendChanged(components, previous.tracerPid != current.tracerPid, "tracer");
    appendChanged(components, previous.cgroup != current.cgroup, "cgroup");
    appendChanged(components, previous.networkNamespace != current.networkNamespace,
                  "network-namespace");
    appendChanged(components,
                  previous.executableIdentitySignature != current.executableIdentitySignature,
                  "executable-identity");
    appendChanged(components, previous.memoryRelationObserved != current.memoryRelationObserved ||
                  previous.memoryProvenanceSignature != current.memoryProvenanceSignature,
                  "memory-provenance");
    appendChanged(components,
                  previous.memoryCoverageComplete != current.memoryCoverageComplete,
                  "memory-coverage");
    appendChanged(components,
                  previous.contextCoverageComplete != current.contextCoverageComplete,
                  "context-coverage");
    std::ostringstream output;
    for (std::size_t i = 0U; i < components.size(); ++i) {
        if (i != 0U) output << ',';
        output << components[i];
    }
    return output.str();
}

ExecutionProvenanceEpochSnapshot advanceExecutionProvenanceEpochs(
    const ExecutionProvenanceEpochCandidateSnapshot& current,
    std::map<std::string, ExecutionProvenanceEpochRecord>& history,
    std::uint64_t& nextEpochId,
    std::uint64_t observerBoundarySequence) {
    ExecutionProvenanceEpochSnapshot result;
    result.relationsEvaluated = current.relationsEvaluated;
    result.bound = current.bound;
    result.degraded = current.degraded;
    result.indeterminate = current.indeterminate;
    result.divergent = current.divergent;
    result.boundedOmitted = current.boundedOmitted;

    std::map<std::string, ExecutionProvenanceEpochRecord> nextHistory;
    for (const auto& [key, candidate] : current.relations) {
        auto previous = history.find(key);
        ExecutionProvenanceEpochRecord record;
        if (previous == history.end()) {
            record.epochId = allocateEpoch(nextEpochId);
            record.revision = 1U;
            record.observerStartSequence = observerBoundarySequence;
            record.candidate = candidate;
        } else if (previous->second.candidate.fingerprint != candidate.fingerprint) {
            record = previous->second;
            const std::uint64_t previousEpochId = record.epochId;
            record.epochId = allocateEpoch(nextEpochId);
            ++record.revision;
            record.changedPreviously = true;
            record.observerStartSequence = observerBoundarySequence;
            const ExecutionProvenanceEpochTransition transition =
                classifyExecutionProvenanceEpochTransition(
                    previous->second.candidate.state, candidate.state, true);
            ExecutionProvenanceEpochTransitionRecord transitionRecord;
            transitionRecord.key = key;
            transitionRecord.pid = candidate.pid;
            transitionRecord.startTimeTicks = candidate.startTimeTicks;
            transitionRecord.previousEpochId = previousEpochId;
            transitionRecord.epochId = record.epochId;
            transitionRecord.revision = record.revision;
            transitionRecord.transition = transition;
            transitionRecord.changedComponents = executionProvenanceEpochChangedComponents(
                previous->second.candidate, candidate);
            result.transitions.push_back(std::move(transitionRecord));
            record.candidate = candidate;
        } else {
            record = previous->second;
            record.candidate = candidate;
        }
        if (record.changedPreviously) ++result.revisedRelations;
        result.relations.emplace(key, record);
        nextHistory.emplace(key, std::move(record));
    }

    for (const auto& [key, previous] : history) {
        (void)previous;
        if (current.relations.find(key) == current.relations.end()) {
            ++result.relationsEnded;
        }
    }
    history = std::move(nextHistory);
    result.nextEpochId = nextEpochId;
    return result;
}

} // namespace rescue
