#include "rescue/persistence_surface_coverage.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {
int failures = 0;
void expect(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}
}

int main() {
    rescue::PersistenceSnapshot snapshot;
    snapshot.surfaceCoverage = {
        {"/etc/systemd/system", "systemd-system", true,
         rescue::PersistenceSurfaceCoverageState::Observed, "complete", 4U, 0U},
        {"/etc/ld.so.preload", "dynamic-loader", false,
         rescue::PersistenceSurfaceCoverageState::Supported, "absent", 0U, 0U},
        {"/root/.ssh/authorized_keys", "authorized-keys", false,
         rescue::PersistenceSurfaceCoverageState::Inaccessible, "permission denied", 0U, 1U},
        {"future-surface", "future", false,
         rescue::PersistenceSurfaceCoverageState::Unsupported, "not implemented", 0U, 0U},
        {"/bounded", "fixture", true,
         rescue::PersistenceSurfaceCoverageState::Bounded, "limit", 2U, 0U},
        {"/indeterminate", "fixture", true,
         rescue::PersistenceSurfaceCoverageState::Indeterminate, "io error", 0U, 1U}
    };

    rescue::InotifyWatchHealth health;
    health.available = true;
    health.activeWatches = 10U;
    health.maximumWatches = 8192U;
    health.addFailures = 2U;
    rescue::InotifyWatchFailure failure;
    failure.path = "/root";
    failure.errorNumber = 13;
    failure.errorMessage = "Permission denied";
    failure.occurrences = 2U;

    auto ledger = rescue::buildPersistenceSurfaceCoverageLedger(snapshot, health, {failure});
    expect(ledger.inventorySurfaces == 6U && ledger.watcherPlanes == 1U,
           "inventory and watcher surface counts are separate");
    expect(ledger.observed == 1U && ledger.supported == 1U && ledger.inaccessible == 3U &&
               ledger.unsupported == 1U && ledger.bounded == 1U && ledger.indeterminate == 1U,
           "all explicit coverage states are counted including watcher inaccessibility");
    expect(!ledger.inventoryCoverageComplete && !ledger.watcherCoverageComplete &&
               !ledger.negativeClaimComplete,
           "partial inventory/watch coverage fails closed for negative claims");

    rescue::PersistenceSnapshot clean;
    clean.surfaceCoverage = {
        {"/etc/systemd/system", "systemd-system", true,
         rescue::PersistenceSurfaceCoverageState::Observed, "complete", 3U, 0U},
        {"/missing", "fixture", false,
         rescue::PersistenceSurfaceCoverageState::Supported, "absent", 0U, 0U}
    };
    rescue::InotifyWatchHealth cleanHealth;
    cleanHealth.available = true;
    cleanHealth.activeWatches = 5U;
    cleanHealth.maximumWatches = 8192U;
    const auto cleanLedger = rescue::buildPersistenceSurfaceCoverageLedger(clean, cleanHealth, {});
    expect(cleanLedger.inventoryCoverageComplete && cleanLedger.watcherCoverageComplete &&
               cleanLedger.negativeClaimComplete,
           "observed plus supported-absent surfaces and complete watcher allow complete ledger coverage");
    expect(std::string(rescue::persistenceSurfaceCoverageStateName(
               rescue::PersistenceSurfaceCoverageState::Unsupported)) == "unsupported",
           "unsupported state has an explicit stable name");

    if (failures != 0) {
        std::cerr << failures << " persistence surface coverage test(s) failed.\n";
        return EXIT_FAILURE;
    }
    std::cout << "All Rescue persistence surface coverage tests passed.\n";
    return EXIT_SUCCESS;
}
