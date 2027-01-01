#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kResourceMeterInventorySchemaVersion = 4U;
inline constexpr const char* kResourceMeterInventoryModel = "rivet-stable-accounting-scope-delta-binding-v1";
inline constexpr const char* kResourceMeterCoverageInterpretation =
    "meter-availability-delta-exact-cgroup-membership-and-stable-scope-binding-evidence-not-per-principal-resource-causality";
inline constexpr std::int64_t kResourceMeterMaximumDeltaWindowMs = 60000;
inline constexpr std::int64_t kResourceMeterFreshnessLimitMs = 15000;
inline constexpr std::size_t kResourceMeterMaximumDeltaValues = 8192U;
inline constexpr std::size_t kResourceMeterMaximumPrincipalSets = 128U;
inline constexpr std::size_t kResourceMeterMaximumPrincipalsPerSet = 512U;

enum class ResourceMeterCoverageState : std::uint32_t {
    Observed = 0U,
    Supported = 1U,
    Inaccessible = 2U,
    Unsupported = 3U,
    Bounded = 4U,
    Indeterminate = 5U
};

const char* resourceMeterCoverageStateName(ResourceMeterCoverageState state);

enum class ResourceMeterDeltaState : std::uint32_t {
    CounterDelta = 0U,
    Unchanged = 1U,
    GaugeIncrease = 2U,
    GaugeDecrease = 3U,
    ResetOrWrap = 4U,
    NotComparable = 5U
};

const char* resourceMeterDeltaStateName(ResourceMeterDeltaState state);

enum class ResourceMeterPrincipalSetState : std::uint32_t {
    Exact = 0U,
    NoLivePrincipals = 1U,
    Inaccessible = 2U,
    Unsupported = 3U,
    Bounded = 4U,
    Indeterminate = 5U
};

const char* resourceMeterPrincipalSetStateName(ResourceMeterPrincipalSetState state);

enum class ResourceMeterScopeDeltaBindingState : std::uint32_t {
    NotApplicable = 0U,
    StableExact = 1U,
    NoLiveAtBothEnds = 2U,
    PrincipalSetChanged = 3U,
    AttributionUnavailable = 4U,
    NotComparable = 5U
};

const char* resourceMeterScopeDeltaBindingStateName(ResourceMeterScopeDeltaBindingState state);

struct ResourceMeterPrincipal {
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    int uid{-1};
    std::string processName;
    std::string executable;
};

struct ResourceMeterPrincipalSet {
    std::string id;
    std::string cgroup;
    std::string source;
    ResourceMeterPrincipalSetState state{ResourceMeterPrincipalSetState::Indeterminate};
    std::string reason;
    std::vector<ResourceMeterPrincipal> principals;
    std::uint64_t omittedPrincipals{0U};
    std::uint64_t unresolvedMembers{0U};
};

struct ResourceMeterValueDelta {
    std::string key;
    ResourceMeterDeltaState state{ResourceMeterDeltaState::NotComparable};
    std::uint64_t previousValue{0U};
    std::uint64_t currentValue{0U};
    std::uint64_t magnitude{0U};
};

struct ResourceMeterRecord {
    std::string id;
    std::string family;
    std::string domain;
    std::string source;
    ResourceMeterCoverageState state{ResourceMeterCoverageState::Indeterminate};
    std::string reason;
    std::string principalSetId;
    ResourceMeterScopeDeltaBindingState scopeDeltaBindingState{ResourceMeterScopeDeltaBindingState::NotApplicable};
    std::string scopeDeltaBindingPrincipalSetId;
    std::string scopeDeltaBindingReason;
    std::uint64_t previousPrincipalCount{0U};
    std::uint64_t currentPrincipalCount{0U};
    std::map<std::string, std::uint64_t> values;
    std::vector<ResourceMeterValueDelta> deltas;
};

struct ResourceMeterInventory {
    std::uint32_t schemaVersion{kResourceMeterInventorySchemaVersion};
    std::int64_t sampledUnixMs{0};
    std::int64_t previousSampledUnixMs{0};
    std::uint64_t deltaWindowMs{0U};
    bool deltaWindowReady{false};
    bool deltaWindowBounded{false};
    std::uint64_t deltaValuesCompared{0U};
    std::uint64_t resetOrWrapValues{0U};
    std::uint64_t gaugeChanges{0U};
    std::uint64_t deltaOmittedValues{0U};
    std::vector<ResourceMeterRecord> records;
    std::vector<ResourceMeterPrincipalSet> principalSets;
    std::uint64_t omittedRecords{0U};
    std::uint64_t omittedPrincipalSets{0U};
    bool attributionAssessmentComplete{false};
    std::uint64_t cgroupsConsidered{0U};
    std::uint64_t cgroupsSampled{0U};
    std::uint64_t interfacesConsidered{0U};
    std::uint64_t interfacesSampled{0U};
    std::uint64_t blockDevicesConsidered{0U};
    std::uint64_t blockDevicesSampled{0U};
    bool assessmentComplete{false};
};

struct ResourceMeterLimits {
    std::size_t maximumCgroups{128U};
    std::size_t maximumInterfaces{64U};
    std::size_t maximumBlockDevices{64U};
    std::size_t maximumRecords{1024U};
    std::size_t maximumPrincipalSets{kResourceMeterMaximumPrincipalSets};
    std::size_t maximumPrincipalsPerSet{kResourceMeterMaximumPrincipalsPerSet};
    std::size_t maximumFileBytes{1024U * 1024U};
};

struct ResourceMeterRoots {
    std::string procRoot{"/proc"};
    std::string cgroupRoot{"/sys/fs/cgroup"};
    std::string blockClassRoot{"/sys/class/block"};
};

ResourceMeterInventory collectResourceMeterInventory(
    const std::map<int, ProcessInfo>& processes,
    const ResourceMeterLimits& limits = ResourceMeterLimits{},
    const ResourceMeterRoots& roots = ResourceMeterRoots{});

bool validateResourceMeterInventory(const ResourceMeterInventory& inventory,
                                    std::string& error);
std::map<ResourceMeterCoverageState, std::uint64_t> countResourceMeterCoverageStates(
    const ResourceMeterInventory& inventory);
std::map<std::string, std::uint64_t> countResourceMeterFamilies(
    const ResourceMeterInventory& inventory);
std::map<ResourceMeterPrincipalSetState, std::uint64_t> countResourceMeterPrincipalSetStates(
    const ResourceMeterInventory& inventory);
std::map<ResourceMeterScopeDeltaBindingState, std::uint64_t> countResourceMeterScopeDeltaBindingStates(
    const ResourceMeterInventory& inventory);
void deriveResourceMeterDeltaWindow(const ResourceMeterInventory& previous,
                                    ResourceMeterInventory& current);
std::string resourceMeterFreshnessState(const ResourceMeterInventory& inventory,
                                        std::int64_t nowUnixMs,
                                        std::int64_t freshnessLimitMs = kResourceMeterFreshnessLimitMs);

} // namespace rescue
