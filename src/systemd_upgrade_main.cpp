#include "rescue/systemd_integrity.hpp"
#include "rescue/version.hpp"

#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {
std::string timestamp() {
    const std::time_t now = std::time(nullptr);
    std::tm value{};
    gmtime_r(&now, &value);
    std::ostringstream output;
    output << std::put_time(&value, "%Y%m%dT%H%M%SZ");
    return output.str();
}

void printReport(const rescue::SystemdIntegrityReport& report) {
    std::cout << "service-unit=" << (report.serviceUnitFound ? report.unitPath : "missing") << '\n'
              << "socket-unit=" << (report.socketUnitFound ? report.socketUnitPath : "missing") << '\n'
              << "effective-exec-start=" << report.effectiveExecStart << '\n';
    for (const auto& item : report.dropIns) {
        if (!item.containsExecStart) continue;
        std::cout << "drop-in=" << item.path << "; classification="
                  << (item.knownLegacyOverride ? "known-legacy" : "unknown-conflict") << '\n';
    }
    for (const auto& error : report.errors) std::cout << "error=" << error << '\n';
}
}

int main(int argc, char** argv) {
    std::string mode = "verify";
    std::string root = "/";
    std::string bindir = "/usr/local/bin";
    for (int index = 1; index < argc; ++index) {
        const std::string argument = argv[index];
        if (argument == "verify" || argument == "preflight" || argument == "migrate") {
            mode = argument;
        } else if ((argument == "--root" || argument == "--bindir") && index + 1 < argc) {
            const std::string value = argv[++index];
            if (argument == "--root") root = value; else bindir = value;
        } else if (argument == "--help") {
            std::cout << rescue::kDisplayVersion << " systemd upgrade helper\n"
                      << "Usage: rescue-systemd-upgrade [preflight|migrate|verify] [--root PATH] [--bindir PATH]\n";
            return 0;
        } else {
            std::cerr << "unknown argument: " << argument << '\n';
            return 2;
        }
    }

    rescue::SystemdIntegrityReport report = rescue::inspectSystemdIntegrity(root, bindir);
    if (mode == "preflight") {
        printReport(report);
        const std::string etcPrefix = (root == "/" ? "" : root) + "/etc/systemd/system/";
        const std::string runPrefix = (root == "/" ? "" : root) + "/run/systemd/system/";
        const bool administratorUnit = report.unitPath.rfind(etcPrefix, 0U) == 0U ||
                                       report.unitPath.rfind(runPrefix, 0U) == 0U;
        const bool administratorUnitInvalid = administratorUnit &&
            (report.unitExecStart.find(bindir + "/rescue-collector") != 0U ||
             report.unitExecStart.find("--idle-exit-ms 1000") == std::string::npos);
        if (report.hasUnknownConflict || !report.errors.empty() || administratorUnitInvalid) {
            std::cerr << "Refusing installation: unknown or unreadable systemd lifecycle override conflicts with Rescue.\n";
            return 3;
        }
        return 0;
    }
    if (mode == "migrate") {
        std::vector<std::string> actions;
        std::string error;
        if (!rescue::migrateKnownLegacySystemdOverrides(root, bindir, timestamp(), actions, error)) {
            std::cerr << "Migration failed: " << error << '\n';
            return 3;
        }
        for (const auto& action : actions) std::cout << action << '\n';
        report = rescue::inspectSystemdIntegrity(root, bindir);
    }
    printReport(report);
    if (!report.valid()) {
        std::cerr << "Systemd lifecycle verification failed. Required collector command: "
                  << bindir << "/rescue-collector --idle-exit-ms 1000\n";
        return 3;
    }
    std::cout << "Systemd lifecycle configuration verified.\n";
    return 0;
}
