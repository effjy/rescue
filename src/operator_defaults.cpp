#include "rescue/operator_defaults.hpp"

#include <cstdlib>
#include <sys/stat.h>
#include <unistd.h>

namespace rescue {
namespace {

bool regularFile(const std::string& path) {
    if (path.empty()) return false;
    struct stat status{};
    return ::stat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode);
}

std::string homeDirectory() {
    const char* home = std::getenv("HOME");
    if (!home || *home == '\0') return {};
    std::string result(home);
    while (result.size() > 1U && result.back() == '/') result.pop_back();
    return result;
}

std::string underHome(const std::string& home, const char* name) {
    if (home.empty()) return {};
    return home + "/" + name;
}

} // namespace

OperatorDefaultPaths operatorDefaultPaths() {
    const std::string home = homeDirectory();
    OperatorDefaultPaths paths;
    paths.baselinePath = underHome(home, "approved.baseline");
    paths.baselinePrivateKeyPath = underHome(home, "baseline-private.pem");
    paths.baselinePublicKeyPath = underHome(home, "baseline-public.pem");
    paths.evidencePrivateKeyPath = underHome(home, "rescue-evidence-private.pem");
    paths.evidencePublicKeyPath = underHome(home, "rescue-evidence-public.pem");
    return paths;
}

bool operatorDefaultMonitorProfileComplete(const OperatorDefaultPaths& paths) {
    return regularFile(paths.baselinePath) &&
           regularFile(paths.baselinePublicKeyPath) &&
           regularFile(paths.evidencePrivateKeyPath) &&
           ::access(paths.baselinePath.c_str(), R_OK) == 0 &&
           ::access(paths.baselinePublicKeyPath.c_str(), R_OK) == 0 &&
           ::access(paths.evidencePrivateKeyPath.c_str(), R_OK) == 0;
}

} // namespace rescue
