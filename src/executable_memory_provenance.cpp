#include "rescue/executable_memory_provenance.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <map>
#include <sstream>
#include <utility>

namespace rescue {
namespace {

bool completeMemoryCoverage(const MemoryMapSnapshot& snapshot) {
    return snapshot.available && !snapshot.truncated && snapshot.unreadableProcesses == 0U &&
           snapshot.malformedLines == 0U && snapshot.oversizedLines == 0U &&
           snapshot.recordsTruncated == 0U && snapshot.processesTruncated == 0U;
}

bool suspiciousMapping(const ExecutableMapping& mapping,
                       const ProcessInfo* process,
                       bool& expectedJit) {
    expectedJit = false;
    if (!mapping.executable) return false;
    if (mapping.writable) {
        if (expectedJitWritableExecutableMapping(mapping, process)) {
            expectedJit = true;
            return false;
        }
        return true;
    }
    return mapping.kind == ExecutableMappingKind::Deleted ||
           mapping.kind == ExecutableMappingKind::Memfd;
}

void countState(ExecutableMemoryProvenanceSnapshot& snapshot,
                ExecutableMemoryProvenanceState state) {
    switch (state) {
        case ExecutableMemoryProvenanceState::Coherent:
            ++snapshot.coherent;
            break;
        case ExecutableMemoryProvenanceState::PrincipalDivergence:
            ++snapshot.principalDivergence;
            break;
        case ExecutableMemoryProvenanceState::Indeterminate:
            ++snapshot.indeterminate;
            break;
    }
}

bool principalDivergence(ExecutableIdentityState state) {
    return state == ExecutableIdentityState::PathReplaced ||
           state == ExecutableIdentityState::PathMissing ||
           state == ExecutableIdentityState::MappingConflict;
}

} // namespace

const char* executableMemoryProvenanceStateName(ExecutableMemoryProvenanceState state) {
    switch (state) {
        case ExecutableMemoryProvenanceState::Coherent: return "coherent";
        case ExecutableMemoryProvenanceState::PrincipalDivergence:
            return "principal-divergence";
        case ExecutableMemoryProvenanceState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

bool executableMemoryProvenanceStateIsPositive(ExecutableMemoryProvenanceState state) {
    return state == ExecutableMemoryProvenanceState::PrincipalDivergence;
}

const char* executableMemoryProvenanceTransitionName(
    ExecutableMemoryProvenanceTransition transition) {
    switch (transition) {
        case ExecutableMemoryProvenanceTransition::None: return "none";
        case ExecutableMemoryProvenanceTransition::ContextChanged: return "context-changed";
        case ExecutableMemoryProvenanceTransition::EnteredPrincipalDivergence:
            return "entered-principal-divergence";
        case ExecutableMemoryProvenanceTransition::PrincipalDivergenceChanged:
            return "principal-divergence-changed";
        case ExecutableMemoryProvenanceTransition::PrincipalDivergenceResolved:
            return "principal-divergence-resolved";
        case ExecutableMemoryProvenanceTransition::BecameIndeterminate:
            return "became-indeterminate";
        case ExecutableMemoryProvenanceTransition::RelationEnded: return "relation-ended";
    }
    return "none";
}

ExecutableMemoryProvenanceTransition classifyExecutableMemoryProvenanceTransition(
    ExecutableMemoryProvenanceState previous,
    ExecutableMemoryProvenanceState current,
    bool signatureChanged) {
    if (!executableMemoryProvenanceStateIsPositive(previous) &&
        current == ExecutableMemoryProvenanceState::PrincipalDivergence) {
        return ExecutableMemoryProvenanceTransition::EnteredPrincipalDivergence;
    }
    if (previous == ExecutableMemoryProvenanceState::PrincipalDivergence &&
        current == ExecutableMemoryProvenanceState::PrincipalDivergence && signatureChanged) {
        return ExecutableMemoryProvenanceTransition::PrincipalDivergenceChanged;
    }
    if (previous == ExecutableMemoryProvenanceState::PrincipalDivergence &&
        current == ExecutableMemoryProvenanceState::Coherent) {
        return ExecutableMemoryProvenanceTransition::PrincipalDivergenceResolved;
    }
    if ((previous == ExecutableMemoryProvenanceState::Coherent ||
         previous == ExecutableMemoryProvenanceState::PrincipalDivergence) &&
        current == ExecutableMemoryProvenanceState::Indeterminate) {
        return ExecutableMemoryProvenanceTransition::BecameIndeterminate;
    }
    if (previous == ExecutableMemoryProvenanceState::Coherent &&
        current == ExecutableMemoryProvenanceState::Coherent && signatureChanged) {
        return ExecutableMemoryProvenanceTransition::ContextChanged;
    }
    return ExecutableMemoryProvenanceTransition::None;
}

ExecutableMemoryProvenanceSnapshot buildExecutableMemoryProvenanceContinuity(
    const MemoryMapSnapshot& memoryMaps,
    const std::map<int, ProcessInfo>& processes,
    const ExecutableIdentitySnapshot& executableIdentity,
    const ExecutableMemoryProvenanceLimits& limits) {
    ExecutableMemoryProvenanceSnapshot result;
    result.mappingsConsidered = memoryMaps.records.size();
    result.memoryCoverageComplete = completeMemoryCoverage(memoryMaps);

    struct PendingRelation {
        ExecutableMemoryProvenanceRelation relation;
        const ProcessInfo* process{nullptr};
        const ExecutableMapping* representativeWx{nullptr};
    };
    std::map<std::string, PendingRelation> pending;
    std::size_t retainedMappings = 0U;

    for (const auto& mapping : memoryMaps.records) {
        const auto processIt = processes.find(mapping.pid);
        const ProcessInfo* process = processIt == processes.end() ? nullptr : &processIt->second;
        bool expectedJit = false;
        if (!suspiciousMapping(mapping, process, expectedJit)) {
            if (expectedJit) ++result.expectedJitExcluded;
            continue;
        }
        ++result.suspiciousMappings;
        if (retainedMappings >= limits.maximumMappings || mapping.pid <= 0 ||
            mapping.processStartTimeTicks == 0U) {
            ++result.boundedOmitted;
            continue;
        }
        const std::string key = executableIdentityKey(mapping.pid, mapping.processStartTimeTicks);
        auto inserted = pending.emplace(key, PendingRelation{});
        PendingRelation& item = inserted.first->second;
        if (inserted.second) {
            if (pending.size() > limits.maximumRelations) {
                pending.erase(inserted.first);
                ++result.boundedOmitted;
                continue;
            }
            item.relation.key = key;
            item.relation.pid = mapping.pid;
            item.relation.startTimeTicks = mapping.processStartTimeTicks;
            if (process && process->startTimeTicks == mapping.processStartTimeTicks) {
                item.process = process;
                item.relation.processName = process->name;
                item.relation.executable = process->exe;
            }
        }
        if (item.relation.mappingIdentities.size() >= limits.maximumMappingsPerRelation) {
            ++result.boundedOmitted;
            continue;
        }
        ++retainedMappings;
        ++item.relation.suspiciousMappings;
        if (mapping.writable && mapping.executable) {
            ++item.relation.nonJitWritableExecutable;
            if (!item.representativeWx) item.representativeWx = &mapping;
        }
        if (mapping.kind == ExecutableMappingKind::Deleted) {
            ++item.relation.deletedExecutable;
        }
        if (mapping.kind == ExecutableMappingKind::Memfd) {
            ++item.relation.memfdExecutable;
        }
        item.relation.mappingIdentities.push_back(executableMappingIdentity(mapping));
    }

    for (auto& [key, item] : pending) {
        auto& relation = item.relation;
        std::sort(relation.mappingIdentities.begin(), relation.mappingIdentities.end());
        if (item.representativeWx && item.process) {
            const auto runtime = executableMemoryRuntimeContext(
                *item.representativeWx, item.process, memoryMaps);
            relation.libffiLoaded = runtime.libffiLoaded;
            relation.glibFamilyLoaded = runtime.glibFamilyLoaded;
            relation.pythonRuntime = runtime.pythonRuntime;
            relation.plausibleFfiTrampolineContext = runtime.plausibleFfiTrampoline;
            if (runtime.plausibleFfiTrampoline) ++result.plausibleFfiContext;
        }

        const auto identity = executableIdentity.witnesses.find(key);
        if (!item.process || identity == executableIdentity.witnesses.end()) {
            relation.state = ExecutableMemoryProvenanceState::Indeterminate;
            relation.reason =
                "suspicious executable memory is observed, but exact process/executable identity witness is unavailable";
        } else {
            relation.executableIdentityState = identity->second.state;
            if (identity->second.state == ExecutableIdentityState::Indeterminate) {
                relation.state = ExecutableMemoryProvenanceState::Indeterminate;
                relation.reason =
                    "suspicious executable memory is observed, but principal executable-object continuity is indeterminate: " +
                    identity->second.reason;
            } else if (principalDivergence(identity->second.state)) {
                relation.state = ExecutableMemoryProvenanceState::PrincipalDivergence;
                relation.reason =
                    "suspicious executable memory remains attached to an exact process identity whose executable-object continuity diverges: " +
                    identity->second.reason +
                    (result.memoryCoverageComplete
                         ? "; global executable-memory inventory is complete"
                         : "; global executable-memory inventory is incomplete, but this positive divergence is supported by the retained exact relation");
            } else {
                relation.state = ExecutableMemoryProvenanceState::Coherent;
                relation.reason =
                    "this retained suspicious executable-memory relation remains attached to an exact process identity with coherent executable-object continuity; global inventory completeness=" +
                    std::string(result.memoryCoverageComplete ? "true" : "false") +
                    "; coherence applies only to the observed retained relation and does not prove no additional mappings, allocation origin, or benignity";
            }
        }
        ++result.relationsEvaluated;
        countState(result, relation.state);
        result.relations.emplace(key, std::move(relation));
    }
    return result;
}

std::string executableMemoryProvenanceRelationSignature(
    const ExecutableMemoryProvenanceRelation& relation) {
    return canonicalFrame({
        "executable-memory-provenance-signature-v2",
        executableMemoryProvenanceStateName(relation.state), std::to_string(relation.pid),
        std::to_string(relation.startTimeTicks),
        executableIdentityStateName(relation.executableIdentityState),
        relation.nonJitWritableExecutable ? "1" : "0", relation.deletedExecutable ? "1" : "0",
        relation.memfdExecutable ? "1" : "0", relation.libffiLoaded ? "1" : "0",
        relation.glibFamilyLoaded ? "1" : "0", relation.pythonRuntime ? "1" : "0",
        relation.plausibleFfiTrampolineContext ? "1" : "0", canonicalFrame(relation.mappingIdentities)
    });
}

} // namespace rescue
