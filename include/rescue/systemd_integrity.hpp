#pragma once

#include <string>
#include <vector>

namespace rescue {

struct SystemdDropInFinding {
    std::string path;
    bool containsExecStart{false};
    bool resetsExecStart{false};
    bool knownLegacyOverride{false};
    std::vector<std::string> execStartValues;
};

struct SystemdIntegrityReport {
    std::string root;
    std::string unitPath;
    std::string socketUnitPath;
    std::string unitExecStart;
    std::string effectiveExecStart;
    std::vector<SystemdDropInFinding> dropIns;
    std::vector<std::string> errors;
    bool serviceUnitFound{false};
    bool socketUnitFound{false};
    bool requiredIdleExitPresent{false};
    bool expectedCollectorBinaryPresent{false};
    bool hasKnownLegacyConflict{false};
    bool hasUnknownConflict{false};

    bool valid() const {
        return serviceUnitFound && socketUnitFound && requiredIdleExitPresent &&
               expectedCollectorBinaryPresent && !hasKnownLegacyConflict &&
               !hasUnknownConflict && errors.empty();
    }
};

SystemdIntegrityReport inspectSystemdIntegrity(const std::string& root,
                                               const std::string& bindir);

bool migrateKnownLegacySystemdOverrides(const std::string& root,
                                        const std::string& bindir,
                                        const std::string& backupTag,
                                        std::vector<std::string>& actions,
                                        std::string& error);

} // namespace rescue
