#include "rescue/baseline_capture.hpp"

#include <iostream>
#include <string>

namespace {

int failures = 0;
void require(bool condition, const std::string& message) {
    if (condition) return;
    ++failures;
    std::cerr << "FAIL: " << message << '\n';
}

} // namespace

int main() {
    rescue::Baseline inventory;
    rescue::CollectorSnapshot first;
    rescue::ProcessInfo process;
    process.exe = "/usr/bin/example";
    first.processes.emplace(101, process);
    first.sockets.listeners.insert("tcp:127.0.0.1:22");
    first.sockets.remotes.insert("tcp:203.0.113.9:443");
    first.modules.insert("example_module");
    first.mounts.insert("/example [ext4] <- /dev/example");

    rescue::mergeBaselineCalibrationSnapshot(inventory, first);
    require(inventory.processExecutables.count("/usr/bin/example") == 1U,
            "collector process executable is learned");
    require(inventory.listeners == first.sockets.listeners,
            "collector listeners are learned without direct rescanning");
    require(inventory.remotes == first.sockets.remotes,
            "collector remotes are learned without direct rescanning");
    require(inventory.modules == first.modules,
            "collector modules are learned without direct rescanning");
    require(inventory.mounts == first.mounts,
            "collector mount view is learned exactly");

    rescue::CollectorSnapshot final;
    final.criticalHashes["/etc/shadow"] = "sha256=privileged-digest;mode=640;uid=0;gid=42";
    final.sysctls["kernel.kptr_restrict"] = "2";
    final.persistence.entries["file:/root/.profile"] = "sha256=privileged-profile";
    final.persistence.packageIntegrity["/usr/bin/sudo"] = "verified";
    final.kernelTaint = 7;

    inventory.criticalHashes["/etc/shadow"] = "sha256=unreadable";
    inventory.persistenceEntries["file:/root/.profile"] = "unreadable";
    rescue::replaceBaselinePolicySnapshot(inventory, final);

    require(inventory.criticalHashes == final.criticalHashes,
            "final privileged critical-file snapshot replaces lower-visibility state");
    require(inventory.persistenceEntries == final.persistence.entries,
            "final privileged persistence snapshot replaces lower-visibility state");
    require(inventory.packageIntegrity == final.persistence.packageIntegrity,
            "package policy comes from the collector snapshot");
    require(inventory.sysctls == final.sysctls && inventory.kernelTaint == 7,
            "sysctl and taint policy come from the collector snapshot");
    require(inventory.criticalHashes.at("/etc/shadow").find("unreadable") == std::string::npos,
            "unreadable direct-scan placeholder cannot survive privileged snapshot replacement");

    if (failures != 0) return 1;
    std::cout << "Baseline collector-capture tests passed.\n";
    return 0;
}
