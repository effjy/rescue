#include "rescue/executable_memory_provenance.hpp"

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

rescue::ProcessInfo process(int pid, std::uint64_t start, const std::string& exe) {
    rescue::ProcessInfo p;
    p.pid = pid;
    p.startTimeTicks = start;
    p.name = "fixture";
    p.exe = exe;
    return p;
}

rescue::ExecutableMapping wx(int pid, std::uint64_t start) {
    rescue::ExecutableMapping m;
    m.pid = pid;
    m.processStartTimeTicks = start;
    m.startAddress = 0x1000U;
    m.endAddress = 0x2000U;
    m.readable = true;
    m.writable = true;
    m.executable = true;
    m.privateMapping = true;
    m.kind = rescue::ExecutableMappingKind::Anonymous;
    return m;
}

rescue::ExecutableIdentitySnapshot identity(int pid, std::uint64_t start,
                                            rescue::ExecutableIdentityState state) {
    rescue::ExecutableIdentitySnapshot snapshot;
    rescue::ExecutableIdentityWitness witness;
    witness.pid = pid;
    witness.startTimeTicks = start;
    witness.processName = "fixture";
    witness.executablePath = "/usr/bin/fixture";
    witness.state = state;
    witness.reason = state == rescue::ExecutableIdentityState::Coherent
        ? "objects agree" : "fixture divergence";
    snapshot.witnesses.emplace(rescue::executableIdentityKey(pid, start), witness);
    return snapshot;
}

void testCoherentAndDivergentPrincipal() {
    std::map<int, rescue::ProcessInfo> processes{{42, process(42, 900U, "/usr/bin/fixture")}};
    rescue::MemoryMapSnapshot maps;
    maps.records.push_back(wx(42, 900U));

    auto coherent = rescue::buildExecutableMemoryProvenanceContinuity(
        maps, processes, identity(42, 900U, rescue::ExecutableIdentityState::Coherent));
    require(coherent.relationsEvaluated == 1U && coherent.coherent == 1U &&
                coherent.principalDivergence == 0U,
            "non-JIT W+X with coherent exact principal remains provenance-coherent");
    const auto& relation = coherent.relations.begin()->second;
    require(relation.nonJitWritableExecutable == 1U &&
                relation.state == rescue::ExecutableMemoryProvenanceState::Coherent,
            "coherent relation retains W+X evidence without suppression");
    require(relation.interpretation == "provenance_coherence_evidence_not_benignity_verdict",
            "coherent provenance is not a benignity verdict");

    auto divergent = rescue::buildExecutableMemoryProvenanceContinuity(
        maps, processes, identity(42, 900U, rescue::ExecutableIdentityState::PathReplaced));
    require(divergent.principalDivergence == 1U &&
                rescue::executableMemoryProvenanceStateIsPositive(
                    divergent.relations.begin()->second.state),
            "W+X attached to a replaced principal executable enters positive divergence");
}

void testExpectedJitExcludedAndRelationLocalCoverage() {
    std::map<int, rescue::ProcessInfo> processes{{77, process(77, 101U, "/usr/bin/firefox")}};
    rescue::MemoryMapSnapshot maps;
    auto jit = wx(77, 101U);
    jit.kind = rescue::ExecutableMappingKind::Special;
    jit.path = "[anon:js-executable-memory]";
    maps.records.push_back(jit);
    auto result = rescue::buildExecutableMemoryProvenanceContinuity(
        maps, processes, identity(77, 101U, rescue::ExecutableIdentityState::Coherent));
    require(result.expectedJitExcluded == 1U && result.relationsEvaluated == 0U,
            "explicit expected JIT W+X is excluded from suspicious provenance relations");

    maps.records.clear();
    maps.records.push_back(wx(77, 101U));
    maps.truncated = true;
    result = rescue::buildExecutableMemoryProvenanceContinuity(
        maps, processes, identity(77, 101U, rescue::ExecutableIdentityState::Coherent));
    require(result.coherent == 1U && result.indeterminate == 0U &&
                !result.memoryCoverageComplete,
            "global inventory truncation remains explicit without poisoning an observed exact relation");
    require(result.relations.begin()->second.reason.find("global inventory completeness=false") !=
                std::string::npos,
            "relation explains that coherence is local while global inventory is incomplete");

    rescue::ExecutableIdentitySnapshot missingIdentity;
    result = rescue::buildExecutableMemoryProvenanceContinuity(
        maps, processes, missingIdentity);
    require(result.indeterminate == 1U && !result.memoryCoverageComplete,
            "missing exact principal witness still fails the retained relation closed");
}

void testDelimiterSafeSignature() {
    rescue::ExecutableMemoryProvenanceRelation first;
    first.state = rescue::ExecutableMemoryProvenanceState::Coherent;
    first.mappingIdentities = {"alpha;beta", "gamma"};
    rescue::ExecutableMemoryProvenanceRelation second = first;
    second.mappingIdentities = {"alpha", "beta;gamma"};
    require(rescue::executableMemoryProvenanceRelationSignature(first) !=
                rescue::executableMemoryProvenanceRelationSignature(second),
            "memory provenance signature must frame mapping identities unambiguously");
}

void testContextOnlyFfiAndTransitions() {
    std::map<int, rescue::ProcessInfo> processes{{9, process(9, 500U, "/usr/bin/python3")}};
    rescue::MemoryMapSnapshot maps;
    maps.records.push_back(wx(9, 500U));
    auto ffi = wx(9, 500U);
    ffi.writable = false;
    ffi.startAddress = 0x3000U;
    ffi.endAddress = 0x4000U;
    ffi.kind = rescue::ExecutableMappingKind::File;
    ffi.path = "/usr/lib/x86_64-linux-gnu/libffi.so.8";
    ffi.device = "08:01";
    ffi.inode = 10U;
    maps.records.push_back(ffi);
    auto glib = ffi;
    glib.startAddress = 0x5000U;
    glib.endAddress = 0x6000U;
    glib.path = "/usr/lib/x86_64-linux-gnu/libglib-2.0.so.0";
    glib.inode = 11U;
    maps.records.push_back(glib);

    auto result = rescue::buildExecutableMemoryProvenanceContinuity(
        maps, processes, identity(9, 500U, rescue::ExecutableIdentityState::Coherent));
    require(result.plausibleFfiContext == 1U &&
                result.relations.begin()->second.plausibleFfiTrampolineContext,
            "bounded libffi/runtime context is retained as plausible context");
    require(result.relations.begin()->second.runtimeContextInterpretation ==
                "context_only_not_allocation_origin_proof",
            "runtime context explicitly refuses allocation-origin proof");

    require(rescue::classifyExecutableMemoryProvenanceTransition(
                rescue::ExecutableMemoryProvenanceState::Coherent,
                rescue::ExecutableMemoryProvenanceState::PrincipalDivergence, true) ==
                rescue::ExecutableMemoryProvenanceTransition::EnteredPrincipalDivergence,
            "coherent to principal divergence enters a positive seam");
    require(rescue::classifyExecutableMemoryProvenanceTransition(
                rescue::ExecutableMemoryProvenanceState::PrincipalDivergence,
                rescue::ExecutableMemoryProvenanceState::Coherent, true) ==
                rescue::ExecutableMemoryProvenanceTransition::PrincipalDivergenceResolved,
            "principal divergence can explicitly resolve");
    require(rescue::classifyExecutableMemoryProvenanceTransition(
                rescue::ExecutableMemoryProvenanceState::Coherent,
                rescue::ExecutableMemoryProvenanceState::Coherent, true) ==
                rescue::ExecutableMemoryProvenanceTransition::ContextChanged,
            "coherent mapping/runtime context change is informationally representable");
}

} // namespace

int main() {
    testCoherentAndDivergentPrincipal();
    testExpectedJitExcludedAndRelationLocalCoverage();
    testContextOnlyFfiAndTransitions();
    testDelimiterSafeSignature();
    std::cout << "All Rescue executable-memory provenance continuity tests passed.\n";
    return 0;
}
