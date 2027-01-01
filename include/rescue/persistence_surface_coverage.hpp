#pragma once

#include "rescue/inotify_watcher.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kPersistenceSurfaceCoverageSchemaVersion = 1U;
inline constexpr const char* kPersistenceSurfaceCoverageModel =
    "persistence-surface-coverage-ledger-v1";
inline constexpr const char* kPersistenceSurfaceCoverageInvariant =
    "explicit-persistence-surface-coverage-v1";

const char* persistenceSurfaceCoverageStateName(PersistenceSurfaceCoverageState state);

struct PersistenceSurfaceCoverageLedger {
    std::size_t inventorySurfaces{0U};
    std::size_t watcherPlanes{0U};
    std::size_t observed{0U};
    std::size_t supported{0U};
    std::size_t inaccessible{0U};
    std::size_t unsupported{0U};
    std::size_t bounded{0U};
    std::size_t indeterminate{0U};
    std::uint64_t entriesObserved{0U};
    std::uint64_t errorsObserved{0U};
    bool inventoryCoverageComplete{false};
    bool watcherCoverageComplete{false};
    bool negativeClaimComplete{false};
    std::vector<PersistenceSurfaceCoverageRecord> records;
};

PersistenceSurfaceCoverageLedger buildPersistenceSurfaceCoverageLedger(
    const PersistenceSnapshot& persistence,
    const InotifyWatchHealth& watcherHealth,
    const std::vector<InotifyWatchFailure>& watcherFailures);

} // namespace rescue
