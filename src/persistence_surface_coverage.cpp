#include "rescue/persistence_surface_coverage.hpp"

#include <sstream>

namespace rescue {
namespace {

void countState(PersistenceSurfaceCoverageLedger& ledger,
                PersistenceSurfaceCoverageState state) {
    switch (state) {
        case PersistenceSurfaceCoverageState::Observed: ++ledger.observed; break;
        case PersistenceSurfaceCoverageState::Supported: ++ledger.supported; break;
        case PersistenceSurfaceCoverageState::Inaccessible: ++ledger.inaccessible; break;
        case PersistenceSurfaceCoverageState::Unsupported: ++ledger.unsupported; break;
        case PersistenceSurfaceCoverageState::Bounded: ++ledger.bounded; break;
        case PersistenceSurfaceCoverageState::Indeterminate: ++ledger.indeterminate; break;
    }
}

} // namespace

const char* persistenceSurfaceCoverageStateName(PersistenceSurfaceCoverageState state) {
    switch (state) {
        case PersistenceSurfaceCoverageState::Observed: return "observed";
        case PersistenceSurfaceCoverageState::Supported: return "supported";
        case PersistenceSurfaceCoverageState::Inaccessible: return "inaccessible";
        case PersistenceSurfaceCoverageState::Unsupported: return "unsupported";
        case PersistenceSurfaceCoverageState::Bounded: return "bounded";
        case PersistenceSurfaceCoverageState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

PersistenceSurfaceCoverageLedger buildPersistenceSurfaceCoverageLedger(
    const PersistenceSnapshot& persistence,
    const InotifyWatchHealth& watcherHealth,
    const std::vector<InotifyWatchFailure>& watcherFailures) {
    PersistenceSurfaceCoverageLedger ledger;
    ledger.records = persistence.surfaceCoverage;
    ledger.inventorySurfaces = persistence.surfaceCoverage.size();

    for (const auto& record : persistence.surfaceCoverage) {
        countState(ledger, record.state);
        ledger.entriesObserved += record.entriesObserved;
        ledger.errorsObserved += record.errorsObserved;
    }
    if (persistence.surfaceCoverageOmitted != 0U) {
        PersistenceSurfaceCoverageRecord omitted;
        omitted.path = "collector-persistence-surface-ledger";
        omitted.category = "inventory-ledger";
        omitted.state = PersistenceSurfaceCoverageState::Bounded;
        omitted.reason = "additional persistence surface coverage records were omitted by the collector bound";
        omitted.errorsObserved = persistence.surfaceCoverageOmitted;
        ledger.records.push_back(omitted);
        countState(ledger, omitted.state);
        ledger.errorsObserved += omitted.errorsObserved;
    }

    PersistenceSurfaceCoverageRecord watcher;
    watcher.path = "configured-inotify-persistence-roots";
    watcher.category = "event-watch";
    watcher.recursive = true;
    watcher.entriesObserved = static_cast<std::uint64_t>(watcherHealth.activeWatches);
    watcher.errorsObserved = watcherHealth.addFailures;
    ++ledger.watcherPlanes;

    std::ostringstream reason;
    if (!watcherHealth.available) {
        watcher.state = PersistenceSurfaceCoverageState::Indeterminate;
        reason << "inotify backend unavailable; configured persistence event surfaces were not observed";
    } else if (watcherHealth.truncated) {
        watcher.state = PersistenceSurfaceCoverageState::Bounded;
        reason << "inotify watch limit reached; active=" << watcherHealth.activeWatches
               << "; limit=" << watcherHealth.maximumWatches;
    } else if (!watcherFailures.empty() || watcherHealth.addFailures != 0U) {
        watcher.state = PersistenceSurfaceCoverageState::Inaccessible;
        reason << "one or more configured persistence watch paths could not be installed; failures="
               << watcherHealth.addFailures << "; distinct=" << watcherFailures.size();
    } else {
        watcher.state = PersistenceSurfaceCoverageState::Observed;
        reason << "configured persistence event-watch roots installed within current bound; active="
               << watcherHealth.activeWatches;
    }
    watcher.reason = reason.str();
    ledger.records.push_back(watcher);
    countState(ledger, watcher.state);
    ledger.errorsObserved += watcher.errorsObserved;

    for (const auto& failure : watcherFailures) {
        PersistenceSurfaceCoverageRecord failedPath;
        failedPath.path = failure.path;
        failedPath.category = "event-watch-path";
        failedPath.recursive = true;
        failedPath.state = PersistenceSurfaceCoverageState::Inaccessible;
        failedPath.reason = "inotify watch installation failed: " + failure.errorMessage +
            " (errno=" + std::to_string(failure.errorNumber) + ")";
        failedPath.errorsObserved = failure.occurrences;
        ledger.records.push_back(failedPath);
        countState(ledger, failedPath.state);
        ledger.errorsObserved += failedPath.errorsObserved;
    }

    ledger.inventoryCoverageComplete = persistence.surfaceCoverage.size() > 0U &&
                                       persistence.surfaceCoverageOmitted == 0U;
    for (const auto& record : persistence.surfaceCoverage) {
        if (record.state == PersistenceSurfaceCoverageState::Inaccessible ||
            record.state == PersistenceSurfaceCoverageState::Unsupported ||
            record.state == PersistenceSurfaceCoverageState::Bounded ||
            record.state == PersistenceSurfaceCoverageState::Indeterminate) {
            ledger.inventoryCoverageComplete = false;
            break;
        }
    }
    ledger.watcherCoverageComplete = watcher.state == PersistenceSurfaceCoverageState::Observed;
    ledger.negativeClaimComplete = ledger.inventoryCoverageComplete &&
                                   ledger.watcherCoverageComplete;
    return ledger;
}

} // namespace rescue
