#include "rescue/persistence_coherence.hpp"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
int failures = 0;

void expect(bool condition, const std::string& message) {
    if (!condition) {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

struct TempTree {
    fs::path root;
    TempTree() {
        std::string pattern = "/tmp/rescue-persistence-coherence-XXXXXX";
        char* created = ::mkdtemp(pattern.data());
        if (!created) throw std::runtime_error("mkdtemp failed");
        root = created;
    }
    ~TempTree() {
        std::error_code error;
        fs::remove_all(root, error);
    }
};

void writeFile(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path);
    output << content;
    output.close();
    if (!output) throw std::runtime_error("write failed: " + path.string());
}

rescue::FileObjectIdentity objectIdentity(const fs::path& path) {
    struct stat status {};
    if (::stat(path.c_str(), &status) != 0) throw std::runtime_error("stat failed");
    rescue::FileObjectIdentity identity;
    identity.deviceMajor = static_cast<std::uint64_t>(::major(status.st_dev));
    identity.deviceMinor = static_cast<std::uint64_t>(::minor(status.st_dev));
    identity.inode = static_cast<std::uint64_t>(status.st_ino);
    return identity;
}

std::vector<std::string> rootsFor(const TempTree& tree) {
    return {(tree.root / "etc").string(), (tree.root / "run").string(),
            (tree.root / "local").string(), (tree.root / "vendor").string()};
}

rescue::SystemdServiceDeclaration supportedDeclaration(
    const std::string& unit, const std::string& path,
    const rescue::FileObjectIdentity& object) {
    rescue::SystemdServiceDeclaration declaration;
    declaration.unitName = unit;
    declaration.sourcePath = "/etc/systemd/system/" + unit;
    declaration.declaredExecutable = path;
    declaration.supported = true;
    declaration.targetObjectObserved = true;
    declaration.targetObject = object;
    declaration.reason = "test";
    return declaration;
}

rescue::ExecutableIdentityWitness witnessFor(
    const rescue::ProcessInfo& process,
    rescue::ExecutableIdentityState state,
    const rescue::FileObjectIdentity& mapped,
    const rescue::FileObjectIdentity& current) {
    rescue::ExecutableIdentityWitness witness;
    witness.pid = process.pid;
    witness.startTimeTicks = process.startTimeTicks;
    witness.processName = process.name;
    witness.executablePath = process.exe;
    witness.mappingPath = process.exe;
    witness.state = state;
    witness.mappingObjectObserved = true;
    witness.mappingObject = mapped;
    witness.mappingObjects.push_back(mapped);
    witness.currentPathObserved = true;
    witness.currentPathObject = current;
    witness.reason = "test witness";
    return witness;
}

void testConservativeUnitParser() {
    TempTree tree;
    const fs::path vendor = tree.root / "vendor";
    const fs::path etc = tree.root / "etc";
    fs::create_directories(vendor);
    fs::create_directories(etc);
    const fs::path executableA = tree.root / "bin/demo-a";
    const fs::path executableB = tree.root / "bin/demo-b";
    writeFile(executableA, "a\n");
    writeFile(executableB, "b\n");

    writeFile(vendor / "demo.service",
              "[Unit]\nDescription=demo\n[Service]\nExecStart=" +
                  executableA.string() + " --flag\n");
    auto snapshot = rescue::scanSystemdServiceDeclarations(rootsFor(tree));
    expect(snapshot.supported == 1U, "simple absolute vendor ExecStart is supported");
    expect(snapshot.declarations.at("demo.service").declaredExecutable == executableA.string(),
           "simple ExecStart executable is parsed exactly");
    expect(snapshot.declarations.at("demo.service").targetObjectObserved,
           "current declared target object is observed");

    writeFile(etc / "demo.service",
              "[Service]\nExecStart=" + executableB.string() + "\n");
    snapshot = rescue::scanSystemdServiceDeclarations(rootsFor(tree));
    expect(snapshot.declarations.at("demo.service").sourcePath ==
               (etc / "demo.service").string(),
           "higher-precedence /etc-style root wins over vendor root");
    expect(snapshot.declarations.at("demo.service").declaredExecutable == executableB.string(),
           "effective higher-precedence target is used");

    writeFile(etc / "demo.service.d/override.conf",
              "[Service]\nExecStart=\nExecStart=" + executableA.string() + "\n");
    snapshot = rescue::scanSystemdServiceDeclarations(rootsFor(tree));
    expect(!snapshot.declarations.at("demo.service").supported,
           "drop-in override makes v1 declaration unsupported");
    expect(snapshot.declarations.at("demo.service").reason.find("drop-in") != std::string::npos,
           "drop-in rejection explains uncertainty");

    fs::remove_all(etc / "demo.service.d");
    writeFile(etc / "demo.service",
              "[Service]\nExecStart=" + executableA.string() + "\nExecStart=" +
                  executableB.string() + "\n");
    snapshot = rescue::scanSystemdServiceDeclarations(rootsFor(tree));
    expect(!snapshot.declarations.at("demo.service").supported,
           "multiple ExecStart directives are rejected");

    writeFile(etc / "demo.service",
              "[Service]\nRootDirectory=/srv/chroot\nExecStart=" + executableA.string() + "\n");
    snapshot = rescue::scanSystemdServiceDeclarations(rootsFor(tree));
    expect(!snapshot.declarations.at("demo.service").supported,
           "RootDirectory path context is rejected");

    writeFile(etc / "demo.service", "[Service]\nExecStart=$DEMO --flag\n");
    snapshot = rescue::scanSystemdServiceDeclarations(rootsFor(tree));
    expect(!snapshot.declarations.at("demo.service").supported,
           "environment-derived executable path is rejected");
}

void testRuntimeCoherenceStates() {
    TempTree tree;
    const fs::path executableA = tree.root / "bin/a";
    const fs::path executableB = tree.root / "bin/b";
    writeFile(executableA, "a\n");
    writeFile(executableB, "b\n");
    const auto objectA = objectIdentity(executableA);
    const auto objectB = objectIdentity(executableB);

    rescue::ProcessInfo process;
    process.pid = 1234;
    process.startTimeTicks = 5678U;
    process.name = "demo";
    process.exe = executableB.string();
    process.cgroup = "/system.slice/demo.service";
    std::map<int, rescue::ProcessInfo> processes{{process.pid, process}};

    rescue::SystemdServiceDeclarationSnapshot declarations;
    declarations.unitsConsidered = 1U;
    declarations.supported = 1U;
    declarations.declarations.emplace(
        "demo.service", supportedDeclaration("demo.service", executableB.string(), objectB));

    rescue::ExecutableIdentitySnapshot identity;
    auto witness = witnessFor(process, rescue::ExecutableIdentityState::Coherent,
                              objectB, objectB);
    identity.witnesses.emplace(rescue::executableIdentityKey(process.pid, process.startTimeTicks),
                               witness);
    auto snapshot = rescue::buildPersistenceTransitionCoherence(
        declarations, processes, identity);
    expect(snapshot.coherent == 1U && snapshot.positiveSeams == 0U,
           "matching service cgroup/path/object is coherent");
    expect(snapshot.runtimeMatched == 1U, "coherent runtime relation is counted");

    identity.witnesses.clear();
    witness = witnessFor(process, rescue::ExecutableIdentityState::PathReplaced,
                         objectA, objectB);
    identity.witnesses.emplace(rescue::executableIdentityKey(process.pid, process.startTimeTicks),
                               witness);
    snapshot = rescue::buildPersistenceTransitionCoherence(declarations, processes, identity);
    expect(snapshot.targetObjectDivergence == 1U && snapshot.positiveSeams == 1U,
           "running older executable object against current declared target is a positive seam");

    declarations.declarations.at("demo.service").targetObjectObserved = false;
    declarations.declarations.at("demo.service").targetMissing = true;
    identity.witnesses.clear();
    witness = witnessFor(process, rescue::ExecutableIdentityState::PathMissing,
                         objectA, objectA);
    witness.currentPathObserved = false;
    witness.currentPathMissing = true;
    identity.witnesses.emplace(rescue::executableIdentityKey(process.pid, process.startTimeTicks),
                               witness);
    snapshot = rescue::buildPersistenceTransitionCoherence(declarations, processes, identity);
    expect(snapshot.targetMissing == 1U && snapshot.positiveSeams == 1U,
           "missing declared target with an exact bound runtime is a positive persistence seam");

    processes.clear();
    identity.witnesses.clear();
    snapshot = rescue::buildPersistenceTransitionCoherence(declarations, processes, identity);
    expect(snapshot.targetMissing == 0U && snapshot.noRunningTarget == 1U &&
               snapshot.positiveSeams == 0U,
           "missing target without an exact runtime binding remains neutral configuration context");

    declarations.declarations.at("demo.service") =
        supportedDeclaration("demo.service", executableB.string(), objectB);
    processes.clear();
    identity.witnesses.clear();
    snapshot = rescue::buildPersistenceTransitionCoherence(declarations, processes, identity);
    expect(snapshot.noRunningTarget == 1U && snapshot.positiveSeams == 0U,
           "no observed runtime target is neutral rather than suspicious");
}

void testAlternatePathAndBounds() {
    TempTree tree;
    const fs::path target = tree.root / "bin/target";
    const fs::path alias = tree.root / "bin/alias";
    writeFile(target, "same\n");
    if (::link(target.c_str(), alias.c_str()) != 0) throw std::runtime_error("hard link failed");
    const auto object = objectIdentity(target);

    rescue::SystemdServiceDeclarationSnapshot declarations;
    declarations.unitsConsidered = 1U;
    declarations.supported = 1U;
    declarations.declarations.emplace(
        "alias.service", supportedDeclaration("alias.service", target.string(), object));

    rescue::ProcessInfo process;
    process.pid = 2000;
    process.startTimeTicks = 3000U;
    process.name = "alias";
    process.exe = alias.string();
    process.cgroup = "/system.slice/alias.service";
    std::map<int, rescue::ProcessInfo> processes{{process.pid, process}};

    rescue::ExecutableIdentitySnapshot identity;
    identity.witnesses.emplace(
        rescue::executableIdentityKey(process.pid, process.startTimeTicks),
        witnessFor(process, rescue::ExecutableIdentityState::Coherent, object, object));
    auto snapshot = rescue::buildPersistenceTransitionCoherence(
        declarations, processes, identity);
    expect(snapshot.coherent == 1U,
           "alternate pathname is coherent when mapped object equals declared target object");

    rescue::PersistenceCoherenceLimits limits;
    limits.maximumRelations = 0U;
    snapshot = rescue::buildPersistenceTransitionCoherence(
        declarations, processes, identity, limits);
    expect(snapshot.relations.empty() && snapshot.boundedOmitted >= 1U &&
               snapshot.nodeCount == 0U && snapshot.edgeCount == 0U,
           "relation bound omits whole relations rather than partial topology");

    limits = rescue::PersistenceCoherenceLimits{};
    limits.maximumNodes = 3U;
    snapshot = rescue::buildPersistenceTransitionCoherence(
        declarations, processes, identity, limits);
    expect(snapshot.relations.empty() && snapshot.boundedOmitted == 1U &&
               snapshot.nodeCount == 0U && snapshot.edgeCount == 0U,
           "node capacity preflight atomically omits a relation topology");

    limits = rescue::PersistenceCoherenceLimits{};
    limits.maximumEdges = 3U;
    snapshot = rescue::buildPersistenceTransitionCoherence(
        declarations, processes, identity, limits);
    expect(snapshot.relations.empty() && snapshot.boundedOmitted == 1U &&
               snapshot.nodeCount == 0U && snapshot.edgeCount == 0U,
           "edge capacity preflight atomically omits a relation topology");

    identity.truncated = 7U;
    limits = rescue::PersistenceCoherenceLimits{};
    snapshot = rescue::buildPersistenceTransitionCoherence(
        declarations, processes, identity, limits);
    expect(snapshot.coherent == 1U && snapshot.boundedOmitted == 0U &&
               snapshot.executableIdentityOmitted == 7U,
           "upstream executable-identity omission is reported separately from graph bounds");
}

void testDelimiterSafeSignature() {
    rescue::PersistenceCoherenceRelation first;
    first.state = rescue::PersistenceCoherenceState::Coherent;
    first.unitPath = "/tmp/unit|a";
    first.declaredExecutable = "/tmp/b";
    first.processExecutable = "/tmp/c";
    first.reason = "ok";
    rescue::PersistenceCoherenceRelation second = first;
    second.unitPath = "/tmp/unit";
    second.declaredExecutable = "a|/tmp/b";
    expect(rescue::persistenceCoherenceRelationSignature(first) !=
               rescue::persistenceCoherenceRelationSignature(second),
           "persistence signature must frame legal delimiter characters unambiguously");
}

void testTransitionClassifier() {
    using S = rescue::PersistenceCoherenceState;
    using T = rescue::PersistenceCoherenceTransition;
    expect(rescue::classifyPersistenceCoherenceTransition(
               S::Coherent, S::TargetObjectDivergence, true) == T::EnteredSeam,
           "coherent to positive is entered-seam");
    expect(rescue::classifyPersistenceCoherenceTransition(
               S::TargetObjectDivergence, S::TargetObjectDivergence, true) == T::ChangedSeam,
           "same positive state with changed object relation is changed-seam");
    expect(rescue::classifyPersistenceCoherenceTransition(
               S::TargetObjectDivergence, S::Coherent, true) == T::ResolvedSeam,
           "positive to coherent is resolved-seam");
    expect(rescue::classifyPersistenceCoherenceTransition(
               S::TargetMissing, S::NoRunningTarget, true) == T::ResolvedSeam,
           "missing declaration target resolving to present/no-runtime is resolved-seam");
    expect(rescue::classifyPersistenceCoherenceTransition(
               S::TargetObjectDivergence, S::Indeterminate, true) ==
               T::SeamBecameIndeterminate,
           "positive to indeterminate preserves prior seam history");
    expect(rescue::classifyPersistenceCoherenceTransition(
               S::TargetObjectDivergence, S::TargetObjectDivergence, false) == T::None,
           "unchanged positive relation does not spam transitions");
}

} // namespace

int main() {
    testConservativeUnitParser();
    testRuntimeCoherenceStates();
    testAlternatePathAndBounds();
    testTransitionClassifier();
    testDelimiterSafeSignature();
    if (failures != 0) {
        std::cerr << failures << " persistence-coherence test(s) failed.\n";
        return 1;
    }
    std::cout << "Persistence Transition Coherence tests passed.\n";
    return 0;
}
