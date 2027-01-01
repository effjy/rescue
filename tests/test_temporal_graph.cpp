#include "rescue/temporal_graph.hpp"

#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}

rescue::ExecutableIdentityWitness witness(
    rescue::ExecutableIdentityState state,
    rescue::FileObjectIdentity mapped,
    rescue::FileObjectIdentity current,
    bool currentObserved = true) {
    rescue::ExecutableIdentityWitness result;
    result.pid = 4242;
    result.startTimeTicks = 777U;
    result.processName = "fixture";
    result.executablePath = "/tmp/rescue-graph-fixture";
    result.mappingPath = result.executablePath;
    result.state = state;
    result.reason = "fixture reason";
    if (mapped.inode != 0U) {
        result.mappingObjectObserved = true;
        result.mappingObject = mapped;
        result.mappingObjects.push_back(mapped);
    }
    if (currentObserved) {
        result.currentPathObserved = true;
        result.currentPathObject = current;
    }
    return result;
}

rescue::ExecutableIdentitySnapshot snapshotOf(
    rescue::ExecutableIdentityWitness value) {
    rescue::ExecutableIdentitySnapshot snapshot;
    snapshot.processesConsidered = 1U;
    snapshot.processesEvaluated = 1U;
    snapshot.witnesses.emplace(
        rescue::executableIdentityKey(value.pid, value.startTimeTicks), std::move(value));
    return snapshot;
}

const rescue::ExecutableObjectSeam& onlySeam(
    const rescue::TemporalConsistencyGraphSnapshot& graph) {
    require(graph.seams.size() == 1U, "expected exactly one seam result");
    return graph.seams.begin()->second;
}

void testCoherentGraph() {
    const rescue::FileObjectIdentity object{8U, 1U, 99U};
    auto value = witness(rescue::ExecutableIdentityState::Coherent, object, object);
    const auto graph = rescue::buildTemporalConsistencyGraph(snapshotOf(std::move(value)));
    require(graph.schemaVersion == 1U, "graph schema changed");
    require(graph.model == rescue::kTemporalConsistencyGraphModel, "graph model changed");
    require(graph.invariant == rescue::kExecutableObjectSeamInvariant, "invariant changed");
    require(graph.identitiesEvaluated == 1U && graph.coherent == 1U &&
            graph.positiveSeams == 0U && graph.indeterminate == 0U,
            "coherent graph counters are wrong");
    require(graph.nodes.size() == 3U, "coherent graph must deduplicate same mapped/current object node");
    require(graph.edges.size() == 3U, "coherent graph edge count is wrong");
    require(onlySeam(graph).state == rescue::ExecutableObjectSeamState::Coherent,
            "coherent identity mapped to wrong seam state");
}

void testObjectDivergence() {
    const rescue::FileObjectIdentity oldObject{8U, 1U, 99U};
    const rescue::FileObjectIdentity newObject{8U, 1U, 100U};
    auto value = witness(rescue::ExecutableIdentityState::PathReplaced, oldObject, newObject);
    value.reason = "running executable object differs from current path object";
    const auto graph = rescue::buildTemporalConsistencyGraph(snapshotOf(std::move(value)));
    const auto& seam = onlySeam(graph);
    require(seam.state == rescue::ExecutableObjectSeamState::ObjectDivergence,
            "path-replaced must become object-divergence invariant state");
    require(graph.objectDivergence == 1U && graph.positiveSeams == 1U,
            "object-divergence counters are wrong");
    require(seam.mappedObjects.size() == 1U && seam.currentPathObject == "8:1:100",
            "object-divergence object identities were not preserved");
    require(graph.nodes.size() == 4U && graph.edges.size() == 3U,
            "object-divergence graph topology is wrong");
}

void testPathMissing() {
    const rescue::FileObjectIdentity mapped{8U, 2U, 123U};
    auto value = witness(rescue::ExecutableIdentityState::PathMissing, mapped, {}, false);
    value.currentPathMissing = true;
    value.reason = "pathname vanished while mapped object remains";
    const auto graph = rescue::buildTemporalConsistencyGraph(snapshotOf(std::move(value)));
    const auto& seam = onlySeam(graph);
    require(seam.state == rescue::ExecutableObjectSeamState::PathMissing,
            "path-missing identity mapped to wrong seam state");
    require(seam.currentPathMissing && seam.currentPathObject == "missing",
            "path-missing graph did not preserve missing current object");
    require(graph.pathMissing == 1U && graph.positiveSeams == 1U,
            "path-missing counters are wrong");
}

void testMappingConflict() {
    rescue::ExecutableIdentityWitness value;
    value.pid = 5000;
    value.startTimeTicks = 900U;
    value.processName = "conflict";
    value.executablePath = "/tmp/conflict";
    value.mappingPath = value.executablePath;
    value.state = rescue::ExecutableIdentityState::MappingConflict;
    value.reason = "multiple executable objects retained";
    value.mappingObjects = {{8U, 3U, 200U}, {8U, 3U, 201U}};
    const auto graph = rescue::buildTemporalConsistencyGraph(snapshotOf(std::move(value)));
    const auto& seam = onlySeam(graph);
    require(seam.state == rescue::ExecutableObjectSeamState::MappingConflict,
            "mapping-conflict identity mapped to wrong seam state");
    require(seam.mappedObjects.size() == 2U,
            "mapping-conflict must preserve every distinct retained object identity");
    require(graph.mappingConflict == 1U && graph.positiveSeams == 1U,
            "mapping-conflict counters are wrong");
}

void testIndeterminate() {
    rescue::ExecutableIdentityWitness value;
    value.pid = 6000;
    value.startTimeTicks = 901U;
    value.processName = "indeterminate";
    value.executablePath = "/tmp/indeterminate";
    value.state = rescue::ExecutableIdentityState::Indeterminate;
    value.reason = "truncated executable-map coverage cannot establish unique continuity";
    const auto graph = rescue::buildTemporalConsistencyGraph(snapshotOf(std::move(value)));
    require(graph.indeterminate == 1U && graph.positiveSeams == 0U,
            "indeterminate graph counters are wrong");
    require(onlySeam(graph).state == rescue::ExecutableObjectSeamState::Indeterminate,
            "indeterminate identity mapped to wrong invariant state");
}

void testTransitionSemantics() {
    using State = rescue::ExecutableObjectSeamState;
    using Transition = rescue::TemporalSeamTransition;
    require(rescue::classifyTemporalSeamTransition(State::Coherent, State::ObjectDivergence) ==
                Transition::EnteredSeam,
            "coherent -> divergence must enter seam");
    require(rescue::classifyTemporalSeamTransition(State::ObjectDivergence, State::PathMissing) ==
                Transition::ChangedSeam,
            "positive seam state change must remain evidence-bearing");
    require(rescue::classifyTemporalSeamTransition(
                State::ObjectDivergence, State::ObjectDivergence, true) ==
                Transition::ChangedSeam,
            "same-state positive relationship change must emit changed-seam");
    require(rescue::classifyTemporalSeamTransition(
                State::ObjectDivergence, State::ObjectDivergence, false) ==
                Transition::None,
            "unchanged same-state positive seam must not repeat transition evidence");
    require(rescue::classifyTemporalSeamTransition(State::PathMissing, State::Coherent) ==
                Transition::ResolvedSeam,
            "positive seam -> coherent must resolve seam");
    require(rescue::classifyTemporalSeamTransition(State::MappingConflict, State::Indeterminate) ==
                Transition::SeamBecameIndeterminate,
            "positive seam -> indeterminate must preserve visibility loss");
    require(rescue::classifyTemporalSeamTransition(State::Coherent, State::Indeterminate) ==
                Transition::None,
            "ordinary coherence -> indeterminate should not create seam-transition noise");
}

void testTopologyBoundsAreAtomic() {
    const rescue::FileObjectIdentity object{8U, 4U, 300U};
    auto value = witness(rescue::ExecutableIdentityState::Coherent, object, object);
    const auto identity = snapshotOf(std::move(value));

    rescue::TemporalConsistencyGraphLimits nodeLimits;
    nodeLimits.maximumNodes = 2U;
    const auto nodeBounded = rescue::buildTemporalConsistencyGraph(identity, nodeLimits);
    require(nodeBounded.identitiesEvaluated == 0U && nodeBounded.boundedOmitted == 1U,
            "node-bound identity omission must be explicit");
    require(nodeBounded.nodes.empty() && nodeBounded.edges.empty() && nodeBounded.seams.empty(),
            "node-bound omission must not leave partial graph topology");

    rescue::TemporalConsistencyGraphLimits edgeLimits;
    edgeLimits.maximumEdges = 2U;
    const auto edgeBounded = rescue::buildTemporalConsistencyGraph(identity, edgeLimits);
    require(edgeBounded.identitiesEvaluated == 0U && edgeBounded.boundedOmitted == 1U,
            "edge-bound identity omission must be explicit");
    require(edgeBounded.nodes.empty() && edgeBounded.edges.empty() && edgeBounded.seams.empty(),
            "edge-bound omission must not leave partial graph topology");
}

void testDelimiterSafeSignature() {
    rescue::ExecutableObjectSeam first;
    first.state = rescue::ExecutableObjectSeamState::Coherent;
    first.executablePath = "/tmp/a|b";
    first.mappedObjects = {"c"};
    first.currentPathObject = "d";
    first.reason = "e";
    rescue::ExecutableObjectSeam second = first;
    second.executablePath = "/tmp/a";
    second.mappedObjects = {"b|c"};
    require(rescue::executableObjectSeamSignature(first) !=
                rescue::executableObjectSeamSignature(second),
            "temporal seam signature must frame legal delimiter characters unambiguously");
}

void testBounds() {
    rescue::ExecutableIdentitySnapshot identity;
    for (int index = 0; index < 3; ++index) {
        const rescue::FileObjectIdentity object{8U, 1U, static_cast<std::uint64_t>(100 + index)};
        auto value = witness(rescue::ExecutableIdentityState::Coherent, object, object);
        value.pid += index;
        value.startTimeTicks += static_cast<std::uint64_t>(index);
        identity.witnesses.emplace(
            rescue::executableIdentityKey(value.pid, value.startTimeTicks), std::move(value));
    }
    rescue::TemporalConsistencyGraphLimits limits;
    limits.maximumIdentities = 1U;
    const auto graph = rescue::buildTemporalConsistencyGraph(identity, limits);
    require(graph.identitiesEvaluated == 1U && graph.boundedOmitted == 2U,
            "identity graph bound was not explicit");
}

} // namespace

int main() {
    try {
        testCoherentGraph();
        testObjectDivergence();
        testPathMissing();
        testMappingConflict();
        testIndeterminate();
        testTransitionSemantics();
        testTopologyBoundsAreAtomic();
        testBounds();
        testDelimiterSafeSignature();
        std::cout << "Temporal Consistency Graph tests passed.\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Temporal Consistency Graph test failed: " << error.what() << '\n';
        return 1;
    }
}
