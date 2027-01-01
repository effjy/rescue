#include "rescue/systemd_integrity.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>

namespace fs = std::filesystem;

namespace {
void expect(bool value, const std::string& message) {
    if (!value) { std::cerr << "FAILED: " << message << '\n'; std::exit(1); }
}
void write(const fs::path& path, const std::string& content) {
    fs::create_directories(path.parent_path());
    std::ofstream output(path);
    output << content;
    if (!output) { std::cerr << "could not write fixture\n"; std::exit(1); }
}
std::string read(const fs::path& path) {
    std::ifstream input(path);
    return std::string((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
}
}

int main() {
    const fs::path root = fs::temp_directory_path() /
        ("rescue-systemd-integrity-" + std::to_string(::getpid()));
    fs::remove_all(root);
    const std::string bindir = "/usr/local/bin";
    write(root / "usr/lib/systemd/system/rescue-collector.service",
          "[Service]\nExecStart=/usr/local/bin/rescue-collector --idle-exit-ms 1000\n");
    write(root / "usr/lib/systemd/system/rescue-collector.socket", "[Socket]\n");
    write(root / "etc/systemd/system/rescue-collector.service.d/hardening.conf",
          "[Service]\nCPUQuota=50%\n");

    auto clean = rescue::inspectSystemdIntegrity(root.string(), bindir);
    expect(clean.valid(), "clean packaged service is valid");

    write(root / "usr/lib/systemd/system/rescue-collector.service.d/20-shadow.conf",
          "[Service]\nExecStart=\nExecStart=/opt/vendor-wrapper\n");
    write(root / "etc/systemd/system/rescue-collector.service.d/20-shadow.conf",
          "[Service]\nCPUWeight=100\n");
    auto shadowed = rescue::inspectSystemdIntegrity(root.string(), bindir);
    expect(shadowed.valid(), "higher-precedence same-name drop-in masks vendor conflict");

    const fs::path legacy = root / "etc/systemd/system/rescue-collector.service.d/override.conf";
    write(legacy,
          "# preserve me\n[Service]\nCPUAccounting=true\nExecStart=\n"
          "ExecStart=/usr/local/bin/rescue-collector --socket /run/rescue/collector.sock "
          "--socket-group rescue --socket-mode 0660 --network-backend auto "
          "--memory-map-record-limit 16384 --memory-map-per-process 512\n");
    auto stale = rescue::inspectSystemdIntegrity(root.string(), bindir);
    expect(stale.hasKnownLegacyConflict && !stale.hasUnknownConflict,
           "known field override is classified narrowly");
    std::vector<std::string> actions;
    std::string error;
    expect(rescue::migrateKnownLegacySystemdOverrides(root.string(), bindir, "fixture",
                                                       actions, error), error);
    auto migrated = rescue::inspectSystemdIntegrity(root.string(), bindir);
    expect(migrated.valid(), "migration restores packaged lifecycle");
    const std::string migratedText = read(legacy);
    expect(migratedText.find("CPUAccounting=true") != std::string::npos,
           "unrelated hardening is preserved");
    expect(migratedText.find("ExecStart=") == std::string::npos,
           "legacy ExecStart directives are removed");
    expect(fs::exists(legacy.string() + ".rescue-alpha7-backup-fixture"),
           "original override is backed up outside .conf suffix");

    write(root / "etc/systemd/system/rescue-collector.service.d/unknown.conf",
          "[Service]\nExecStart=\nExecStart=/opt/custom/wrapper --collector\n");
    auto unknown = rescue::inspectSystemdIntegrity(root.string(), bindir);
    expect(unknown.hasUnknownConflict, "unknown replacement fails closed");
    actions.clear(); error.clear();
    expect(!rescue::migrateKnownLegacySystemdOverrides(root.string(), bindir, "fixture2",
                                                        actions, error),
           "unknown conflict is never modified automatically");
    expect(fs::exists(root / "etc/systemd/system/rescue-collector.service.d/unknown.conf"),
           "unknown override remains untouched");
    fs::remove(root / "etc/systemd/system/rescue-collector.service.d/unknown.conf");
    const fs::path linked = root / "etc/systemd/system/rescue-collector.service.d/linked.conf";
    fs::create_symlink("/tmp/not-trusted.conf", linked);
    auto symlinked = rescue::inspectSystemdIntegrity(root.string(), bindir);
    expect(symlinked.hasUnknownConflict && !symlinked.errors.empty(),
           "symlinked drop-in fails closed");

    fs::remove_all(root);
    std::cout << "Systemd installation-integrity tests passed.\n";
    return 0;
}
