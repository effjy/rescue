#include "rescue/baseline_capture.hpp"

namespace rescue {

void mergeBaselineCalibrationSnapshot(Baseline& inventory,
                                      const CollectorSnapshot& snapshot) {
    for (const auto& [pid, process] : snapshot.processes) {
        (void)pid;
        if (!process.exe.empty()) inventory.processExecutables.insert(process.exe);
    }
    inventory.listeners.insert(snapshot.sockets.listeners.begin(), snapshot.sockets.listeners.end());
    inventory.remotes.insert(snapshot.sockets.remotes.begin(), snapshot.sockets.remotes.end());
    inventory.modules.insert(snapshot.modules.begin(), snapshot.modules.end());
    inventory.mounts.insert(snapshot.mounts.begin(), snapshot.mounts.end());
}

void replaceBaselinePolicySnapshot(Baseline& inventory,
                                   const CollectorSnapshot& snapshot) {
    inventory.criticalHashes = snapshot.criticalHashes;
    inventory.sysctls = snapshot.sysctls;
    inventory.persistenceEntries = snapshot.persistence.entries;
    inventory.packageIntegrity = snapshot.persistence.packageIntegrity;
    inventory.kernelTaint = snapshot.kernelTaint;
}

} // namespace rescue
