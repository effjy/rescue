#include "rescue/resource_meter_inventory.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <string>
#include <unistd.h>

namespace {
int failures = 0;

void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

const rescue::ResourceMeterRecord* findRecord(
    const rescue::ResourceMeterInventory& inventory, const std::string& id) {
    for (const auto& record : inventory.records) {
        if (record.id == id) return &record;
    }
    return nullptr;
}

void writeFile(const std::filesystem::path& path, const std::string& value) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream output(path);
    output << value;
}

void testStateNamesAndValidation() {
    using rescue::ResourceMeterCoverageState;
    expect(std::string(rescue::resourceMeterCoverageStateName(ResourceMeterCoverageState::Observed)) == "observed",
           "observed state name is stable");
    expect(std::string(rescue::resourceMeterCoverageStateName(ResourceMeterCoverageState::Inaccessible)) == "inaccessible",
           "inaccessible state name is stable");
    expect(std::string(rescue::resourceMeterCoverageStateName(ResourceMeterCoverageState::Bounded)) == "bounded",
           "bounded state name is stable");
    expect(std::string(rescue::resourceMeterPrincipalSetStateName(
               rescue::ResourceMeterPrincipalSetState::Exact)) == "exact",
           "exact principal-set state name is stable");
    expect(std::string(rescue::resourceMeterPrincipalSetStateName(
               rescue::ResourceMeterPrincipalSetState::NoLivePrincipals)) == "no-live-principals",
           "no-live-principals state name is stable");
    expect(std::string(rescue::resourceMeterScopeDeltaBindingStateName(
               rescue::ResourceMeterScopeDeltaBindingState::StableExact)) == "stable-exact",
           "stable-exact accounting-scope binding state name is stable");

    rescue::ResourceMeterInventory inventory;
    inventory.sampledUnixMs = 1234;
    rescue::ResourceMeterRecord record;
    record.id = "fixture";
    record.family = "psi";
    record.domain = "cpu";
    record.source = "/fixture";
    record.state = ResourceMeterCoverageState::Observed;
    record.reason = "fixture";
    record.scopeDeltaBindingState = rescue::ResourceMeterScopeDeltaBindingState::NotApplicable;
    record.scopeDeltaBindingReason = "fixture global meter";
    record.values["some_total_usec"] = 1U;
    inventory.records.push_back(record);
    inventory.assessmentComplete = true;
    inventory.attributionAssessmentComplete = true;
    std::string error;
    expect(rescue::validateResourceMeterInventory(inventory, error),
           "valid resource-meter inventory is accepted");

    inventory.records.push_back(record);
    error.clear();
    expect(!rescue::validateResourceMeterInventory(inventory, error),
           "duplicate resource-meter identities are rejected");
}

void testFixtureCollection() {
    const auto root = std::filesystem::temp_directory_path() /
        ("rescue-resource-meter-test-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    const auto proc = root / "proc";
    const auto cgroup = root / "cgroup";
    const auto block = root / "block";

    writeFile(cgroup / "cpu.stat",
              "usage_usec 100\nuser_usec 60\nsystem_usec 40\nnr_periods 5\nnr_throttled 1\nthrottled_usec 7\n");
    writeFile(cgroup / "io.stat",
              "8:0 rbytes=100 wbytes=200 rios=3 wios=4 dbytes=0 dios=0\n");
    writeFile(cgroup / "cgroup.procs", "123\n");
    writeFile(proc / "123/stat",
              "123 (fixture) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 456 0 0\n");
    writeFile(cgroup / "memory.current", "4096\n");
    writeFile(cgroup / "memory.stat",
              "anon 1000\nfile 2000\nfile_dirty 300\nfile_writeback 40\npgfault 8\npgmajfault 1\n");
    writeFile(cgroup / "cpu.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=11\n");
    writeFile(cgroup / "memory.pressure",
              "some avg10=0.00 avg60=0.00 avg300=0.00 total=12\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=2\n");
    writeFile(cgroup / "io.pressure",
              "some avg10=0.00 avg60=0.00 avg300=0.00 total=13\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=3\n");
    writeFile(proc / "pressure/cpu", "some avg10=0.00 avg60=0.00 avg300=0.00 total=21\n");
    writeFile(proc / "pressure/memory",
              "some avg10=0.00 avg60=0.00 avg300=0.00 total=22\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=4\n");
    writeFile(proc / "pressure/io",
              "some avg10=0.00 avg60=0.00 avg300=0.00 total=23\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=5\n");
    writeFile(block / "vda/stat", "1 0 2 3 4 0 5 6 0 7 8 9 0 10 11 12 13\n");

    rescue::ResourceMeterRoots roots;
    roots.procRoot = proc.string();
    roots.cgroupRoot = cgroup.string();
    roots.blockClassRoot = block.string();
    rescue::ResourceMeterLimits limits;
    limits.maximumCgroups = 8U;
    limits.maximumInterfaces = 64U;
    limits.maximumBlockDevices = 8U;
    limits.maximumRecords = 128U;

    std::map<int, rescue::ProcessInfo> processes;
    rescue::ProcessInfo process;
    process.pid = 123;
    process.uid = 1000;
    process.startTimeTicks = 456U;
    process.name = "fixture";
    process.exe = "/usr/bin/fixture";
    process.cgroup = "/";
    processes.emplace(process.pid, process);

    const auto inventory = rescue::collectResourceMeterInventory(processes, limits, roots);
    std::string error;
    expect(rescue::validateResourceMeterInventory(inventory, error),
           "fixture resource-meter inventory validates");
    expect(inventory.omittedRecords == 0U, "fixture resource-meter inventory is unbounded");

    expect(inventory.principalSets.size() == 1U,
           "fixture retains one cgroup principal-set witness");
    expect(inventory.attributionAssessmentComplete,
           "exact fixture principal attribution is complete");
    if (inventory.principalSets.size() == 1U) {
        const auto& set = inventory.principalSets.front();
        expect(set.state == rescue::ResourceMeterPrincipalSetState::Exact &&
                   set.principals.size() == 1U && set.principals.front().pid == 123 &&
                   set.principals.front().startTimeTicks == 456U &&
                   set.principals.front().uid == 1000,
               "cgroup.procs joins to the exact live PID/start principal");
    }

    const auto* cpu = findRecord(inventory, "cgroup.cpu:/");
    expect(cpu && cpu->state == rescue::ResourceMeterCoverageState::Observed,
           "cgroup cpu.stat is observed");
    expect(cpu && cpu->values.at("usage_usec") == 100U,
           "cgroup cpu usage counter is parsed");
    expect(cpu && cpu->principalSetId == "cgroup.principals:/",
           "cgroup meter row references its exact principal-set witness");

    const auto* io = findRecord(inventory, "cgroup.io:/");
    expect(io && io->state == rescue::ResourceMeterCoverageState::Observed,
           "cgroup io.stat is observed");
    expect(io && io->values.at("rbytes") == 100U && io->values.at("wbytes") == 200U,
           "cgroup I/O byte counters are parsed");

    const auto* memory = findRecord(inventory, "cgroup.memory:/");
    expect(memory && memory->values.at("current_bytes") == 4096U &&
           memory->values.at("file_dirty") == 300U &&
           memory->values.at("file_writeback") == 40U,
           "cgroup memory/writeback counters are parsed");

    const auto* psi = findRecord(inventory, "psi.system:memory");
    expect(psi && psi->values.at("some_total_usec") == 22U &&
           psi->values.at("full_total_usec") == 4U,
           "PSI total counters are parsed");

    const auto* blockRecord = findRecord(inventory, "block:vda");
    expect(blockRecord && blockRecord->values.at("sectors_read") == 2U &&
           blockRecord->values.at("sectors_written") == 5U,
           "block-device stat counters are parsed");

    bool taskstatsRepresented = false;
    bool rtnetlinkRepresented = false;
    for (const auto& record : inventory.records) {
        taskstatsRepresented = taskstatsRepresented || record.family == "taskstats";
        rtnetlinkRepresented = rtnetlinkRepresented || record.family == "rtnetlink";
    }
    expect(taskstatsRepresented, "taskstats capability is explicitly represented");
    expect(rtnetlinkRepresented, "rtnetlink capability is explicitly represented");

    std::filesystem::remove_all(root);
}

void testBoundsAreExplicit() {
    const auto root = std::filesystem::temp_directory_path() /
        ("rescue-resource-meter-bound-test-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    const auto cgroup = root / "cgroup";
    const auto proc = root / "proc";
    const auto block = root / "block";
    writeFile(cgroup / "cpu.stat", "usage_usec 1\n");
    writeFile(cgroup / "cgroup.procs", "");
    writeFile(cgroup / "io.stat", "");
    writeFile(cgroup / "memory.current", "1\n");
    writeFile(cgroup / "memory.stat", "anon 1\n");
    for (const char* domain : {"cpu", "memory", "io"}) {
        writeFile(cgroup / (std::string(domain) + ".pressure"), "some total=1\n");
        writeFile(proc / "pressure" / domain, "some total=1\n");
    }
    for (int index = 0; index < 3; ++index) {
        writeFile(block / ("dev" + std::to_string(index)) / "stat",
                  "1 0 1 0 1 0 1 0 0 0 0\n");
    }

    rescue::ResourceMeterRoots roots{proc.string(), cgroup.string(), block.string()};
    rescue::ResourceMeterLimits limits;
    limits.maximumBlockDevices = 1U;
    limits.maximumRecords = 128U;
    const auto inventory = rescue::collectResourceMeterInventory({}, limits, roots);
    expect(inventory.omittedRecords >= 2U, "block-device bound increments omitted-record count");
    expect(!inventory.assessmentComplete, "bounded inventory is not assessment-complete");
    const auto* bound = findRecord(inventory, "block:bound");
    expect(bound && bound->state == rescue::ResourceMeterCoverageState::Bounded,
           "block-device bound is explicitly represented");
    std::string error;
    expect(rescue::validateResourceMeterInventory(inventory, error),
           "bounded inventory remains structurally valid");
    std::filesystem::remove_all(root);
}


void testExactPrincipalGenerationRaceIsIndeterminate() {
    const auto root = std::filesystem::temp_directory_path() /
        ("rescue-resource-meter-attribution-race-" + std::to_string(::getpid()));
    std::filesystem::remove_all(root);
    const auto proc = root / "proc";
    const auto cgroup = root / "cgroup";
    const auto block = root / "block";
    writeFile(cgroup / "cgroup.procs", "321\n");
    writeFile(cgroup / "cpu.stat", "usage_usec 1\n");
    writeFile(cgroup / "io.stat", "");
    writeFile(cgroup / "memory.current", "1\n");
    writeFile(cgroup / "memory.stat", "anon 1\n");
    for (const char* domain : {"cpu", "memory", "io"}) {
        writeFile(cgroup / (std::string(domain) + ".pressure"), "some total=1\n");
        writeFile(proc / "pressure" / domain, "some total=1\n");
    }
    // Inventory says generation 700, live /proc now says generation 701: never bind it.
    writeFile(proc / "321/stat",
              "321 (raced) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 701 0 0\n");

    std::map<int, rescue::ProcessInfo> processes;
    rescue::ProcessInfo process;
    process.pid = 321;
    process.uid = 1000;
    process.startTimeTicks = 700U;
    process.name = "raced";
    process.exe = "/usr/bin/raced";
    process.cgroup = "/";
    processes.emplace(process.pid, process);

    rescue::ResourceMeterRoots roots{proc.string(), cgroup.string(), block.string()};
    rescue::ResourceMeterLimits limits;
    limits.maximumRecords = 128U;
    const auto inventory = rescue::collectResourceMeterInventory(processes, limits, roots);
    expect(inventory.principalSets.size() == 1U,
           "raced fixture still emits the cgroup principal-set witness");
    if (inventory.principalSets.size() == 1U) {
        const auto& set = inventory.principalSets.front();
        expect(set.state == rescue::ResourceMeterPrincipalSetState::Indeterminate &&
                   set.principals.empty() && set.unresolvedMembers == 1U,
               "generation mismatch is explicit indeterminate attribution, never stale binding");
    }
    expect(!inventory.attributionAssessmentComplete,
           "generation race prevents a complete attribution assessment");
    std::string error;
    expect(rescue::validateResourceMeterInventory(inventory, error),
           "indeterminate race attribution remains structurally valid evidence");
    std::filesystem::remove_all(root);
}


void testDeltaWindowsAndResetSemantics() {
    rescue::ResourceMeterInventory previous;
    previous.sampledUnixMs = 100000;
    previous.assessmentComplete = true;
    previous.attributionAssessmentComplete = true;
    rescue::ResourceMeterRecord cpu;
    cpu.id = "cgroup.cpu:/"; cpu.family = "cgroup-v2-cpu"; cpu.domain = "cpu";
    cpu.source = "/cgroup/cpu.stat"; cpu.state = rescue::ResourceMeterCoverageState::Observed;
    cpu.reason = "fixture"; cpu.values = {{"usage_usec", 100U}, {"nr_periods", 10U}};
    previous.records.push_back(cpu);
    rescue::ResourceMeterRecord memory;
    memory.id = "cgroup.memory:/"; memory.family = "cgroup-v2-memory"; memory.domain = "memory";
    memory.source = "/cgroup/memory"; memory.state = rescue::ResourceMeterCoverageState::Observed;
    memory.reason = "fixture"; memory.values = {{"current_bytes", 500U}, {"pgfault", 20U}};
    previous.records.push_back(memory);

    rescue::ResourceMeterInventory current = previous;
    current.sampledUnixMs = 105000;
    current.records[0].values["usage_usec"] = 140U;
    current.records[0].values["nr_periods"] = 3U; // reset-or-wrap, not a negative delta
    current.records[1].values["current_bytes"] = 450U; // legitimate gauge decrease
    current.records[1].values["pgfault"] = 25U;
    rescue::deriveResourceMeterDeltaWindow(previous, current);
    expect(current.deltaWindowReady && current.deltaWindowMs == 5000U,
           "consecutive meter samples produce a bounded delta window");
    expect(current.resetOrWrapValues == 1U, "backward monotonic counter is explicit reset-or-wrap");
    expect(current.gaugeChanges == 1U, "gauge decrease is counted as a gauge change, not reset");
    bool sawCpuDelta=false, sawReset=false, sawGaugeDecrease=false;
    for (const auto& record : current.records) for (const auto& delta : record.deltas) {
        if (delta.key == "usage_usec" && delta.state == rescue::ResourceMeterDeltaState::CounterDelta && delta.magnitude == 40U) sawCpuDelta=true;
        if (delta.key == "nr_periods" && delta.state == rescue::ResourceMeterDeltaState::ResetOrWrap) sawReset=true;
        if (delta.key == "current_bytes" && delta.state == rescue::ResourceMeterDeltaState::GaugeDecrease && delta.magnitude == 50U) sawGaugeDecrease=true;
    }
    expect(sawCpuDelta, "monotonic counter delta is computed");
    expect(sawReset, "counter regression preserves reset-or-wrap ambiguity");
    expect(sawGaugeDecrease, "memory gauge decrease is represented without suspicion");
    std::string error;
    expect(rescue::validateResourceMeterInventory(current, error), "delta-bearing inventory validates");
    expect(rescue::resourceMeterFreshnessState(current, 110000) == "fresh", "recent sample is fresh");
    expect(rescue::resourceMeterFreshnessState(current, 130001) == "stale", "old sample is stale");

    rescue::ResourceMeterInventory far = previous;
    far.sampledUnixMs = previous.sampledUnixMs + rescue::kResourceMeterMaximumDeltaWindowMs + 1;
    rescue::deriveResourceMeterDeltaWindow(previous, far);
    expect(!far.deltaWindowReady && far.deltaWindowBounded,
           "overlong sample gap is explicit and produces no comparable delta window");
}


void testStableAccountingScopeDeltaBinding() {
    rescue::ResourceMeterInventory previous;
    previous.sampledUnixMs = 200000;
    previous.assessmentComplete = true;
    previous.attributionAssessmentComplete = true;

    rescue::ResourceMeterPrincipalSet set;
    set.id = "cgroup.principals:/svc";
    set.cgroup = "/svc";
    set.source = "/cgroup/svc/cgroup.procs";
    set.state = rescue::ResourceMeterPrincipalSetState::Exact;
    set.reason = "fixture exact";
    rescue::ResourceMeterPrincipal principal;
    principal.pid = 100;
    principal.startTimeTicks = 700U;
    principal.uid = 1000;
    principal.processName = "worker";
    principal.executable = "/usr/bin/worker";
    set.principals.push_back(principal);
    previous.principalSets.push_back(set);

    rescue::ResourceMeterRecord cpu;
    cpu.id = "cgroup.cpu:/svc";
    cpu.family = "cgroup-v2-cpu";
    cpu.domain = "cpu";
    cpu.source = "/cgroup/svc/cpu.stat";
    cpu.state = rescue::ResourceMeterCoverageState::Observed;
    cpu.reason = "fixture";
    cpu.principalSetId = set.id;
    cpu.values = {{"usage_usec", 100U}};
    previous.records.push_back(cpu);

    rescue::ResourceMeterRecord global;
    global.id = "psi.system:cpu";
    global.family = "psi";
    global.domain = "cpu";
    global.source = "/proc/pressure/cpu";
    global.state = rescue::ResourceMeterCoverageState::Observed;
    global.reason = "fixture";
    global.values = {{"some_total_usec", 100U}};
    previous.records.push_back(global);

    rescue::ResourceMeterInventory stable = previous;
    stable.sampledUnixMs = 205000;
    stable.records[0].values["usage_usec"] = 140U;
    stable.records[1].values["some_total_usec"] = 120U;
    rescue::deriveResourceMeterDeltaWindow(previous, stable);
    expect(stable.records[0].scopeDeltaBindingState ==
               rescue::ResourceMeterScopeDeltaBindingState::StableExact &&
               stable.records[0].scopeDeltaBindingPrincipalSetId == set.id &&
               stable.records[0].previousPrincipalCount == 1U &&
               stable.records[0].currentPrincipalCount == 1U,
           "same exact endpoint membership binds the shared cgroup delta to a stable principal set");
    expect(stable.records[1].scopeDeltaBindingState ==
               rescue::ResourceMeterScopeDeltaBindingState::NotApplicable,
           "global meter remains outside cgroup principal-set delta binding");
    std::string error;
    expect(rescue::validateResourceMeterInventory(stable, error),
           "stable accounting-scope binding validates");

    rescue::ResourceMeterInventory changed = previous;
    changed.sampledUnixMs = 205000;
    changed.records[0].values["usage_usec"] = 141U;
    rescue::ResourceMeterPrincipal second = principal;
    second.pid = 101;
    second.startTimeTicks = 701U;
    changed.principalSets[0].principals.push_back(second);
    rescue::deriveResourceMeterDeltaWindow(previous, changed);
    expect(changed.records[0].scopeDeltaBindingState ==
               rescue::ResourceMeterScopeDeltaBindingState::PrincipalSetChanged &&
               changed.records[0].scopeDeltaBindingPrincipalSetId.empty() &&
               changed.records[0].previousPrincipalCount == 1U &&
               changed.records[0].currentPrincipalCount == 2U,
           "membership change prevents whole-window stable-set binding");
    expect(rescue::validateResourceMeterInventory(changed, error),
           "changed principal-set window remains valid evidence");

    rescue::ResourceMeterInventory unavailable = previous;
    unavailable.sampledUnixMs = 205000;
    unavailable.records[0].values["usage_usec"] = 142U;
    unavailable.principalSets[0].state = rescue::ResourceMeterPrincipalSetState::Indeterminate;
    unavailable.principalSets[0].reason = "fixture attribution race";
    unavailable.principalSets[0].principals.clear();
    unavailable.principalSets[0].unresolvedMembers = 1U;
    unavailable.attributionAssessmentComplete = false;
    rescue::deriveResourceMeterDeltaWindow(previous, unavailable);
    expect(unavailable.records[0].scopeDeltaBindingState ==
               rescue::ResourceMeterScopeDeltaBindingState::AttributionUnavailable &&
               unavailable.records[0].scopeDeltaBindingPrincipalSetId.empty(),
           "indeterminate endpoint attribution prevents stable-set binding");
    expect(rescue::validateResourceMeterInventory(unavailable, error),
           "attribution-unavailable scope binding remains structurally valid");

    rescue::ResourceMeterInventory emptyPrevious = previous;
    emptyPrevious.principalSets[0].state = rescue::ResourceMeterPrincipalSetState::NoLivePrincipals;
    emptyPrevious.principalSets[0].reason = "fixture empty";
    emptyPrevious.principalSets[0].principals.clear();
    rescue::ResourceMeterInventory emptyCurrent = emptyPrevious;
    emptyCurrent.sampledUnixMs = 205000;
    emptyCurrent.records[0].values["usage_usec"] = 143U;
    rescue::deriveResourceMeterDeltaWindow(emptyPrevious, emptyCurrent);
    expect(emptyCurrent.records[0].scopeDeltaBindingState ==
               rescue::ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds &&
               emptyCurrent.records[0].previousPrincipalCount == 0U &&
               emptyCurrent.records[0].currentPrincipalCount == 0U,
           "empty membership at both endpoints is explicit context, not a residual claim");

    const auto counts = rescue::countResourceMeterScopeDeltaBindingStates(stable);
    expect(counts.at(rescue::ResourceMeterScopeDeltaBindingState::StableExact) == 1U &&
               counts.at(rescue::ResourceMeterScopeDeltaBindingState::NotApplicable) == 1U,
           "scope-delta binding states are countable for report checkpoints");
}

} // namespace

int main() {
    testStateNamesAndValidation();
    testFixtureCollection();
    testBoundsAreExplicit();
    testExactPrincipalGenerationRaceIsIndeterminate();
    testDeltaWindowsAndResetSemantics();
    testStableAccountingScopeDeltaBinding();
    if (failures != 0) {
        std::cerr << failures << " resource-meter inventory test(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "Resource meter inventory tests passed.\n";
    return EXIT_SUCCESS;
}
