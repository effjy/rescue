#pragma once

#include <string>

namespace rescue {

struct OperatorDefaultPaths {
    std::string baselinePath;
    std::string baselinePrivateKeyPath;
    std::string baselinePublicKeyPath;
    std::string evidencePrivateKeyPath;
    std::string evidencePublicKeyPath;
};

OperatorDefaultPaths operatorDefaultPaths();
bool operatorDefaultMonitorProfileComplete(const OperatorDefaultPaths& paths);

} // namespace rescue
