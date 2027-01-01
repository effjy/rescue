#include "rescue/execution_provenance_epoch.hpp"

#include <cstdlib>
#include <iostream>
#include <map>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

rescue::ProcessInfo process() {
    rescue::ProcessInfo value;
    value.pid = 4242;
    value.startTimeTicks = 9001U;
    value.uid = 1000;
    value.tracerPid = 0;
    value.name = "fixture";
    value.exe = "/usr/bin/fixture";
    value.cgroup = "/user.slice/fixture.scope";
    value.netNamespace = "net:[4026531840]";
    return value;
}

rescue::ExecutableIdentityWitness identity() {
    rescue::ExecutableIdentityWitness value;
    value.pid = 4242;
    value.startTimeTicks = 9001U;
    value.processName = "fixture";
    value.executablePath = "/usr/bin/fixture";
    value.mappingPath = "/usr/bin/fixture";
    value.state = rescue::ExecutableIdentityState::Coherent;
    value.mappingObjectObserved = true;
    value.mappingObject = {8U, 1U, 123U};
    value.mappingObjects.push_back(value.mappingObject);
    value.currentPathObserved = true;
    value.currentPathObject = value.mappingObject;
    return value;
}

} // namespace

int main() {
    using namespace rescue;
    std::map<int, ProcessInfo> processes{{4242, process()}};
    ExecutableIdentitySnapshot executable;
    executable.witnesses.emplace("4242:9001", identity());
    executable.processesConsidered = 1U;
    executable.processesEvaluated = 1U;
    executable.coherent = 1U;
    ExecutableMemoryProvenanceSnapshot memory;
    memory.memoryCoverageComplete = true;

    auto candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    require(candidates.relationsEvaluated == 1U && candidates.bound == 1U,
            "complete coherent principal should produce one bound candidate");
    const auto& initialCandidate = candidates.relations.at("4242:9001");
    require(initialCandidate.condition == ExecutionProvenanceCondition::Coherent,
            "initial principal should be coherent");
    require(!initialCandidate.memoryRelationObserved,
            "absence of suspicious relation must be represented only as not observed");
    require(initialCandidate.authorizationInterpretation ==
                "binding_primitive_not_authorization",
            "epoch must not claim authorization");

    std::map<std::string, ExecutionProvenanceEpochRecord> sequenceHistory;
    std::uint64_t sequenceNextEpoch = 500U;
    const auto sequenceFirst = advanceExecutionProvenanceEpochs(
        candidates, sequenceHistory, sequenceNextEpoch, 700U);
    require(sequenceFirst.relations.at("4242:9001").observerStartSequence == 700U,
            "first exact epoch records the observer sequence boundary at which it began");
    const auto sequenceSame = advanceExecutionProvenanceEpochs(
        candidates, sequenceHistory, sequenceNextEpoch, 800U);
    require(sequenceSame.transitions.empty() &&
                sequenceSame.relations.at("4242:9001").observerStartSequence == 700U,
            "unchanged epoch retains its original observer-start boundary");
    processes.at(4242).tracerPid = 55;
    const auto sequenceChangedCandidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    const auto sequenceChanged = advanceExecutionProvenanceEpochs(
        sequenceChangedCandidates, sequenceHistory, sequenceNextEpoch, 900U);
    require(sequenceChanged.transitions.size() == 1U &&
                sequenceChanged.relations.at("4242:9001").observerStartSequence == 900U,
            "fresh epoch records a fresh observer-start boundary after a defining transition");
    processes.at(4242).tracerPid = 0;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");

    std::map<std::string, ExecutionProvenanceEpochRecord> history;
    std::uint64_t nextEpoch = 1U;
    auto first = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(first.transitions.empty(), "ordinary first binding must not flood transitions");
    require(first.relations.at("4242:9001").epochId == 1U &&
                first.relations.at("4242:9001").revision == 1U,
            "first exact principal should receive epoch 1 revision 1");

    processes.at(4242).cgroup = "/user.slice/changed.scope";
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto changed = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(changed.transitions.size() == 1U,
            "observed cgroup change must advance provenance epoch");
    require(changed.transitions.front().transition ==
                ExecutionProvenanceEpochTransition::EpochAdvanced,
            "context change should be an epoch advance");
    require(changed.transitions.front().changedComponents.find("cgroup") !=
                std::string::npos,
            "transition should explain cgroup component change");
    require(changed.relations.at("4242:9001").epochId == 2U &&
                changed.relations.at("4242:9001").revision == 2U,
            "context change must rotate epoch id and revision");

    // Global executable-memory inventory incompleteness is checkpoint context,
    // not an epoch-defining fact for every unrelated principal.  No suspicious
    // relation is retained here, and absence is explicitly not claimed.
    memory.memoryCoverageComplete = false;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    const auto globallyIncomplete =
        advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(globallyIncomplete.transitions.empty(),
            "unrelated global memory-inventory incompleteness must not rotate the principal epoch");
    require(globallyIncomplete.relations.at("4242:9001").candidate.state ==
                ExecutionProvenanceEpochState::Bound,
            "a locally evaluable principal remains bound when only global inventory is incomplete");
    require(!globallyIncomplete.relations.at("4242:9001").candidate.globalMemoryInventoryComplete &&
                globallyIncomplete.relations.at("4242:9001").candidate.memoryCoverageComplete,
            "global incompleteness must remain visible without poisoning relation-local memory coverage");
    require(globallyIncomplete.relations.at("4242:9001").epochId == 2U,
            "global inventory churn must not allocate a fresh epoch");

    memory.memoryCoverageComplete = true;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    const auto globallyRestored =
        advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(globallyRestored.transitions.empty() &&
                globallyRestored.relations.at("4242:9001").epochId == 2U,
            "global memory-inventory restoration must not rotate unrelated principals either");

    processes.at(4242).cgroup.clear();
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    const auto contextDegraded =
        advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(contextDegraded.transitions.size() == 1U &&
                contextDegraded.transitions.front().transition ==
                    ExecutionProvenanceEpochTransition::BecameDegraded,
            "relation-local security-context degradation must still rotate the epoch");

    processes.at(4242).cgroup = "/user.slice/changed.scope";
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    const auto contextRestored =
        advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(contextRestored.transitions.size() == 1U &&
                contextRestored.transitions.front().transition ==
                    ExecutionProvenanceEpochTransition::CoverageRestored,
            "relation-local security-context restoration must allocate a fresh epoch");

    executable.witnesses.at("4242:9001").state = ExecutableIdentityState::PathMissing;
    executable.witnesses.at("4242:9001").currentPathObserved = false;
    executable.witnesses.at("4242:9001").currentPathMissing = true;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto diverged = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(diverged.relations.at("4242:9001").candidate.condition ==
                ExecutionProvenanceCondition::Divergent,
            "positive executable-object seam must make provenance condition divergent");
    require(diverged.transitions.size() == 1U &&
                diverged.transitions.front().changedComponents.find("executable-identity") !=
                    std::string::npos,
            "executable-object change must rotate and explain the epoch");

    executable.witnesses.at("4242:9001").state = ExecutableIdentityState::Indeterminate;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto uncertain = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(uncertain.transitions.front().transition ==
                ExecutionProvenanceEpochTransition::BecameIndeterminate,
            "loss of executable witness must invalidate the old epoch");

    executable.witnesses.at("4242:9001") = identity();
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto reestablished = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(reestablished.transitions.front().transition ==
                ExecutionProvenanceEpochTransition::Reestablished,
            "evidence recovery must allocate a fresh epoch rather than revive old one");

    memory.memoryCoverageComplete = true;
    ExecutableMemoryProvenanceRelation relation;
    relation.key = "4242:9001";
    relation.pid = 4242;
    relation.startTimeTicks = 9001U;
    relation.state = ExecutableMemoryProvenanceState::Coherent;
    relation.suspiciousMappings = 1U;
    relation.nonJitWritableExecutable = 1U;
    relation.mappingIdentities.push_back("fixture-map");
    memory.relations[relation.key] = relation;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto memoryChanged = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(memoryChanged.transitions.size() == 1U &&
                memoryChanged.transitions.front().changedComponents.find("memory-provenance") !=
                    std::string::npos,
            "new suspicious executable-memory provenance must rotate the epoch");

    memory.memoryCoverageComplete = false;
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    const auto relationGlobalIncomplete =
        advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(relationGlobalIncomplete.transitions.empty(),
            "global memory-inventory churn must not rotate a locally coherent retained memory relation");
    require(relationGlobalIncomplete.relations.at("4242:9001").candidate.memoryCoverageComplete &&
                !relationGlobalIncomplete.relations.at("4242:9001").candidate.globalMemoryInventoryComplete,
            "retained exact relation must stay locally evaluable while global inventory incompleteness remains visible");

    std::map<std::string, ExecutionProvenanceEpochRecord> delimiterHistory;
    std::uint64_t delimiterNext = 100U;
    processes.at(4242).cgroup = "/a|b";
    processes.at(4242).netNamespace = "c";
    auto delimiterFirstCandidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto delimiterFirst = advanceExecutionProvenanceEpochs(
        delimiterFirstCandidates, delimiterHistory, delimiterNext);
    require(delimiterFirst.transitions.empty(), "first delimiter fixture binding is quiet");
    processes.at(4242).cgroup = "/a";
    processes.at(4242).netNamespace = "b|c";
    auto delimiterSecondCandidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto delimiterSecond = advanceExecutionProvenanceEpochs(
        delimiterSecondCandidates, delimiterHistory, delimiterNext);
    require(delimiterSecond.transitions.size() == 1U,
            "structured context change with delimiter characters must advance the epoch");

    processes.clear();
    candidates = buildExecutionProvenanceEpochCandidates(
        processes, executable, memory, "boot-fixture");
    auto ended = advanceExecutionProvenanceEpochs(candidates, history, nextEpoch);
    require(ended.relationsEnded == 1U && history.empty(),
            "ended exact identities should be retired from bounded epoch history");

    std::cout << "All Rescue execution provenance epoch tests passed.\n";
    return 0;
}
