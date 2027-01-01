#include "rescue/collectors.hpp"

#include <cstdlib>
#include <iostream>
#include <set>
#include <string>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}
}

int main() {
    const rescue::PersistenceSnapshot snapshot = rescue::scanPersistence(32U, 1000U);
    require(snapshot.entries.size() <= 32U, "persistence scan must respect entry bound");
    require(snapshot.scannedEntries >= snapshot.entries.size(), "scan counters must be coherent");
    require(snapshot.scannedEntries <= 32U * 16U,
            "persistence traversal must respect the bounded scan budget");
    require(!snapshot.packageBackend.empty(), "package backend state must be explicit");
    require(!snapshot.surfaceCoverage.empty(),
            "persistence scan must expose surface coverage records");
    std::set<std::string> surfaceIdentities;
    for (const auto& record : snapshot.surfaceCoverage) {
        require(!record.path.empty() && !record.category.empty(),
                "surface coverage identity must be explicit");
        require(surfaceIdentities.insert(record.category + "\0" + record.path).second,
                "surface coverage identities must be unique within a snapshot");
    }
    const rescue::PackageIntegrityCounts counts =
        rescue::countPackageIntegrityStates(snapshot.packageIntegrity);
    require(counts.verified + counts.mismatches + counts.missing +
                counts.ownedUnverified + counts.unowned + counts.unknown ==
                snapshot.packageIntegrity.size(),
            "every package state must be classified exactly once");
    require(counts.mismatches == snapshot.packageMismatches,
            "mismatch counter must match classified states");
    require(counts.missing == snapshot.packageMissing,
            "missing counter must match classified states");
    require(counts.verified + counts.mismatches + counts.missing ==
                snapshot.packageFilesChecked,
            "checksum-tracked counter must exclude coverage-only states");
    std::cout << "Persistence collector tests passed.\n";
    return 0;
}
