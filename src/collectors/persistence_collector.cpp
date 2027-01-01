#include "rescue/collectors.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <memory>
#include <openssl/evp.h>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <tuple>
#include <vector>

namespace rescue {
namespace {

namespace fs = std::filesystem;

using SurfaceState = PersistenceSurfaceCoverageState;

enum class EntryScanResult {
    Ignored,
    Recorded,
    Inaccessible,
    Indeterminate,
    Bounded
};

SurfaceState errorCoverageState(const std::error_code& error) {
    if (error == std::errc::permission_denied ||
        error.value() == EACCES || error.value() == EPERM) {
        return SurfaceState::Inaccessible;
    }
    return SurfaceState::Indeterminate;
}

void recordSurface(PersistenceSnapshot& snapshot, const fs::path& path,
                   const std::string& category, bool recursive,
                   SurfaceState state, const std::string& reason,
                   std::uint64_t entriesObserved, std::uint64_t errorsObserved) {
    constexpr std::size_t kMaximumSurfaceCoverageRecords = 4096U;
    if (snapshot.surfaceCoverage.size() >= kMaximumSurfaceCoverageRecords) {
        ++snapshot.surfaceCoverageOmitted;
        return;
    }
    snapshot.surfaceCoverage.push_back({path.lexically_normal().string(), category, recursive,
                                        state, reason, entriesObserved, errorsObserved});
}

std::string hexDigest(const std::string& path, const EVP_MD* algorithm) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return "unreadable";
    EVP_MD_CTX* raw = EVP_MD_CTX_new();
    if (!raw) return "hash-error";
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(raw, EVP_MD_CTX_free);
    if (EVP_DigestInit_ex(context.get(), algorithm, nullptr) != 1) return "hash-error";
    std::array<char, 64U * 1024U> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = input.gcount();
        if (count > 0 && EVP_DigestUpdate(context.get(), buffer.data(),
                                          static_cast<std::size_t>(count)) != 1) {
            return "hash-error";
        }
    }
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length = 0;
    if (EVP_DigestFinal_ex(context.get(), digest, &length) != 1) return "hash-error";
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int index = 0; index < length; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(digest[index]);
    }
    return output.str();
}

std::string capabilityFingerprint(const std::string& path) {
    std::array<unsigned char, 256> value{};
    const ssize_t count = ::lgetxattr(path.c_str(), "security.capability",
                                      value.data(), value.size());
    if (count < 0) return {};
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (ssize_t index = 0; index < count; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(value[static_cast<std::size_t>(index)]);
    }
    return output.str();
}

std::size_t scanLimit(std::size_t maximumEntries) {
    constexpr std::size_t multiplier = 16U;
    if (maximumEntries > std::numeric_limits<std::size_t>::max() / multiplier) {
        return std::numeric_limits<std::size_t>::max();
    }
    return std::max<std::size_t>(maximumEntries, maximumEntries * multiplier);
}

bool scanBudgetReached(const PersistenceSnapshot& snapshot, std::size_t maximumEntries) {
    return snapshot.entries.size() >= maximumEntries ||
           snapshot.scannedEntries >= scanLimit(maximumEntries);
}

bool shouldRecord(const fs::file_status& status, const std::string& category) {
    if (fs::is_regular_file(status) || fs::is_symlink(status)) return true;
    if (category == "privileged-executable" && fs::is_directory(status)) return false;
    return false;
}

EntryScanResult addEntry(PersistenceSnapshot& snapshot, const fs::path& path,
                         const std::string& category, std::size_t maximum) {
    if (scanBudgetReached(snapshot, maximum)) {
        ++snapshot.truncatedEntries;
        return EntryScanResult::Bounded;
    }
    ++snapshot.scannedEntries;
    std::error_code error;
    const auto status = fs::symlink_status(path, error);
    if (error) {
        return errorCoverageState(error) == SurfaceState::Inaccessible
            ? EntryScanResult::Inaccessible : EntryScanResult::Indeterminate;
    }
    if (!shouldRecord(status, category)) return EntryScanResult::Ignored;

    struct stat metadata{};
    if (::lstat(path.c_str(), &metadata) != 0) {
        return errno == EACCES || errno == EPERM
            ? EntryScanResult::Inaccessible : EntryScanResult::Indeterminate;
    }
    if (category == "privileged-executable" &&
        (metadata.st_mode & (S_ISUID | S_ISGID)) == 0) {
        const std::string capability = capabilityFingerprint(path.string());
        if (capability.empty()) return EntryScanResult::Ignored;
    }

    std::string value = fileFingerprint(path.string());
    const bool contentUnreadable = value.find("sha256=unreadable") != std::string::npos ||
                                   value.find("sha256=hash-error") != std::string::npos;
    const bool contentUnstable = fileFingerprintUnstable(value);
    value += ";category=" + category;
    if ((metadata.st_mode & S_ISUID) != 0) value += ";setuid=true";
    if ((metadata.st_mode & S_ISGID) != 0) value += ";setgid=true";
    const std::string capability = capabilityFingerprint(path.string());
    if (!capability.empty()) value += ";capability=" + capability;
    snapshot.entries.emplace(category + "|" + path.string(), std::move(value));
    if (contentUnstable) return EntryScanResult::Indeterminate;
    return contentUnreadable ? EntryScanResult::Inaccessible : EntryScanResult::Recorded;
}

void scanPath(PersistenceSnapshot& snapshot, const fs::path& path,
              const std::string& category, bool recursive, std::size_t maximum) {
    const std::uint64_t beforeEntries = static_cast<std::uint64_t>(snapshot.entries.size());
    std::error_code error;
    if (scanBudgetReached(snapshot, maximum)) {
        recordSurface(snapshot, path, category, recursive, SurfaceState::Bounded,
                      "global persistence inventory bound reached before this surface",
                      0U, 0U);
        return;
    }
    const auto rootStatus = fs::symlink_status(path, error);
    if (error) {
        if (error == std::errc::no_such_file_or_directory ||
            error == std::errc::not_a_directory) {
            recordSurface(snapshot, path, category, recursive, SurfaceState::Supported,
                          "surface is supported but the configured path is absent on this host",
                          0U, 0U);
        } else {
            const auto state = errorCoverageState(error);
            recordSurface(snapshot, path, category, recursive, state,
                          "could not inspect configured persistence surface: " + error.message(),
                          0U, 1U);
        }
        return;
    }
    if (rootStatus.type() == fs::file_type::not_found) {
        recordSurface(snapshot, path, category, recursive, SurfaceState::Supported,
                      "surface is supported but the configured path is absent on this host",
                      0U, 0U);
        return;
    }
    SurfaceState state = SurfaceState::Observed;
    std::string reason = "configured persistence surface was enumerated within the current bound";
    std::uint64_t errorsObserved = 0U;
    if (!recursive || !fs::is_directory(path, error)) {
        if (error) {
            state = errorCoverageState(error);
            reason = "could not determine persistence surface type: " + error.message();
            errorsObserved = 1U;
        } else {
            const EntryScanResult result = addEntry(snapshot, path, category, maximum);
            if (result == EntryScanResult::Bounded) {
                state = SurfaceState::Bounded;
                reason = "persistence inventory bound was reached while evaluating this surface";
            } else if (result == EntryScanResult::Inaccessible) {
                state = SurfaceState::Inaccessible;
                reason = "one or more persistence objects on this surface were unreadable";
                errorsObserved = 1U;
            } else if (result == EntryScanResult::Indeterminate) {
                state = SurfaceState::Indeterminate;
                reason = "one or more persistence objects could not be evaluated";
                errorsObserved = 1U;
            }
        }
        recordSurface(snapshot, path, category, recursive, state, reason,
                      static_cast<std::uint64_t>(snapshot.entries.size()) - beforeEntries,
                      errorsObserved);
        return;
    }
    fs::recursive_directory_iterator iterator(path, fs::directory_options::none, error);
    if (error) {
        const auto failureState = errorCoverageState(error);
        recordSurface(snapshot, path, category, recursive, failureState,
                      "could not enumerate persistence surface: " + error.message(),
                      0U, 1U);
        return;
    }
    const fs::recursive_directory_iterator end;
    while (!error && iterator != end) {
        const EntryScanResult result = addEntry(snapshot, iterator->path(), category, maximum);
        if (scanBudgetReached(snapshot, maximum)) {
            ++snapshot.truncatedEntries;
            state = SurfaceState::Bounded;
            reason = "persistence inventory bound was reached while enumerating this surface";
            break;
        }
        if (result == EntryScanResult::Inaccessible) {
            state = SurfaceState::Inaccessible;
            reason = "one or more persistence objects on this surface were unreadable";
            ++errorsObserved;
        } else if (result == EntryScanResult::Indeterminate &&
                   state != SurfaceState::Inaccessible) {
            state = SurfaceState::Indeterminate;
            reason = "one or more persistence objects could not be evaluated";
            ++errorsObserved;
        }
        iterator.increment(error);
    }
    if (error) {
        const auto failureState = errorCoverageState(error);
        if (failureState == SurfaceState::Inaccessible || state == SurfaceState::Observed) {
            state = failureState;
        }
        reason = "recursive persistence enumeration stopped on filesystem error: " + error.message();
        ++errorsObserved;
    }
    recordSurface(snapshot, path, category, recursive, state, reason,
                  static_cast<std::uint64_t>(snapshot.entries.size()) - beforeEntries,
                  errorsObserved);
}

void scanUserHome(PersistenceSnapshot& snapshot, const fs::path& home,
                  std::size_t maximum) {
    const std::vector<std::tuple<fs::path, std::string, bool>> paths = {
        {home / ".config/systemd/user", "systemd-user", true},
        {home / ".config/autostart", "desktop-autostart", true},
        {home / ".ssh/authorized_keys", "authorized-keys", false},
        {home / ".ssh/authorized_keys2", "authorized-keys", false},
        {home / ".profile", "shell-startup", false},
        {home / ".bash_profile", "shell-startup", false},
        {home / ".bash_login", "shell-startup", false},
        {home / ".bashrc", "shell-startup", false},
        {home / ".zshrc", "shell-startup", false},
        {home / ".config/fish/config.fish", "shell-startup", false}
    };
    for (const auto& [path, category, recursive] : paths) {
        // /root/.ssh/authorized_keys is deliberately scanned earlier in the
        // system-surface list so it retains its historical priority under a
        // tight global inventory bound. Do not scan the exact same
        // category/path a second time when walking the root home.
        if (home == fs::path("/root") &&
            path == home / ".ssh/authorized_keys" &&
            category == "authorized-keys") {
            continue;
        }
        scanPath(snapshot, path, category, recursive, maximum);
        if (scanBudgetReached(snapshot, maximum)) return;
    }
}

void scanUserHomes(PersistenceSnapshot& snapshot, std::size_t maximum) {
    scanUserHome(snapshot, fs::path("/root"), maximum);
    if (scanBudgetReached(snapshot, maximum)) {
        recordSurface(snapshot, "/home", "user-home-discovery", true, SurfaceState::Bounded,
                      "global persistence inventory bound reached before user-home discovery",
                      0U, 0U);
        return;
    }

    std::error_code error;
    const fs::path homes("/home");
    const auto homeStatus = fs::symlink_status(homes, error);
    if (error) {
        const auto state = (error == std::errc::no_such_file_or_directory)
            ? SurfaceState::Supported : errorCoverageState(error);
        recordSurface(snapshot, homes, "user-home-discovery", true, state,
                      state == SurfaceState::Supported
                          ? "user-home discovery is supported but /home is absent"
                          : "could not enumerate /home for persistence surfaces: " + error.message(),
                      0U, state == SurfaceState::Supported ? 0U : 1U);
        return;
    }
    if (!fs::is_directory(homeStatus)) {
        recordSurface(snapshot, homes, "user-home-discovery", true, SurfaceState::Supported,
                      "user-home discovery is supported but /home is not a directory",
                      0U, 0U);
        return;
    }
    std::uint64_t homesObserved = 0U;
    for (const auto& entry : fs::directory_iterator(
             homes, fs::directory_options::none, error)) {
        if (error || scanBudgetReached(snapshot, maximum)) break;
        std::error_code typeError;
        if (!entry.is_directory(typeError) || typeError) continue;
        ++homesObserved;
        scanUserHome(snapshot, entry.path(), maximum);
    }
    SurfaceState state = SurfaceState::Observed;
    std::string reason = "user-home persistence roots were discovered within the current bound";
    std::uint64_t errorsObserved = 0U;
    if (scanBudgetReached(snapshot, maximum)) {
        state = SurfaceState::Bounded;
        reason = "global persistence inventory bound was reached during user-home discovery";
    } else if (error) {
        state = errorCoverageState(error);
        reason = "user-home discovery stopped on filesystem error: " + error.message();
        errorsObserved = 1U;
    }
    recordSurface(snapshot, homes, "user-home-discovery", true, state, reason,
                  homesObserved, errorsObserved);
}


std::map<std::string, std::string> readInstalledPackageMetadata() {
    std::map<std::string, std::string> result;
    std::ifstream input("/var/lib/dpkg/status");
    if (!input) return result;
    std::string package, version, architecture, status, line;
    auto commit = [&]() {
        if (package.empty()) return;
        const std::string value = "version=" + version + ";architecture=" + architecture +
                                  ";status=" + status;
        result[package] = value;
        if (!architecture.empty()) result[package + ":" + architecture] = value;
    };
    while (std::getline(input, line)) {
        if (line.empty()) {
            commit();
            package.clear(); version.clear(); architecture.clear(); status.clear();
            continue;
        }
        if (line.rfind("Package: ", 0) == 0) package = trim(line.substr(9U));
        else if (line.rfind("Version: ", 0) == 0) version = trim(line.substr(9U));
        else if (line.rfind("Architecture: ", 0) == 0) architecture = trim(line.substr(14U));
        else if (line.rfind("Status: ", 0) == 0) status = trim(line.substr(8U));
    }
    commit();
    return result;
}

void scanAptReleaseMetadata(PersistenceSnapshot& snapshot, std::size_t maximum) {
    const std::uint64_t beforeEntries = static_cast<std::uint64_t>(snapshot.entries.size());
    std::error_code error;
    const fs::path directory("/var/lib/apt/lists");
    if (scanBudgetReached(snapshot, maximum)) {
        recordSurface(snapshot, directory, "apt-release", true, SurfaceState::Bounded,
                      "global persistence inventory bound reached before apt-release metadata scan",
                      0U, 0U);
        return;
    }
    const auto status = fs::symlink_status(directory, error);
    if (error) {
        const auto state = error == std::errc::no_such_file_or_directory
            ? SurfaceState::Supported : errorCoverageState(error);
        recordSurface(snapshot, directory, "apt-release", true, state,
                      state == SurfaceState::Supported
                          ? "apt-release metadata scan is supported but /var/lib/apt/lists is absent"
                          : "could not inspect apt-release metadata root: " + error.message(),
                      0U, state == SurfaceState::Supported ? 0U : 1U);
        return;
    }
    if (!fs::is_directory(status)) {
        recordSurface(snapshot, directory, "apt-release", true, SurfaceState::Supported,
                      "apt-release metadata scan is supported but the configured root is not a directory",
                      0U, 0U);
        return;
    }
    SurfaceState coverageState = SurfaceState::Observed;
    std::string reason = "apt release metadata root was enumerated within the current bound";
    std::uint64_t errorsObserved = 0U;
    for (const auto& entry : fs::directory_iterator(
             directory, fs::directory_options::none, error)) {
        if (error || scanBudgetReached(snapshot, maximum)) break;
        const std::string name = entry.path().filename().string();
        if (name.size() >= 10U && name.compare(name.size() - 10U, 10U, "_InRelease") == 0) {
            const auto result = addEntry(snapshot, entry.path(), "apt-release", maximum);
            if (result == EntryScanResult::Inaccessible) {
                coverageState = SurfaceState::Inaccessible;
                reason = "one or more apt release metadata files were unreadable";
                ++errorsObserved;
            } else if (result == EntryScanResult::Indeterminate &&
                       coverageState != SurfaceState::Inaccessible) {
                coverageState = SurfaceState::Indeterminate;
                reason = "one or more apt release metadata files could not be evaluated";
                ++errorsObserved;
            }
        } else if (name.size() >= 8U && name.compare(name.size() - 8U, 8U, "_Release") == 0) {
            const auto result = addEntry(snapshot, entry.path(), "apt-release", maximum);
            if (result == EntryScanResult::Inaccessible) {
                coverageState = SurfaceState::Inaccessible;
                reason = "one or more apt release metadata files were unreadable";
                ++errorsObserved;
            } else if (result == EntryScanResult::Indeterminate &&
                       coverageState != SurfaceState::Inaccessible) {
                coverageState = SurfaceState::Indeterminate;
                reason = "one or more apt release metadata files could not be evaluated";
                ++errorsObserved;
            }
        }
    }
    if (scanBudgetReached(snapshot, maximum)) {
        coverageState = SurfaceState::Bounded;
        reason = "global persistence inventory bound was reached during apt-release metadata scan";
    } else if (error) {
        coverageState = errorCoverageState(error);
        reason = "apt-release metadata enumeration stopped on filesystem error: " + error.message();
        ++errorsObserved;
    }
    recordSurface(snapshot, directory, "apt-release", true, coverageState, reason,
                  static_cast<std::uint64_t>(snapshot.entries.size()) - beforeEntries,
                  errorsObserved);
}

std::string packageNameFromSuffix(const fs::path& path, const std::string& suffix) {
    std::string name = path.filename().string();
    if (name.size() >= suffix.size() &&
        name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0) {
        name.resize(name.size() - suffix.size());
    }
    return name;
}

bool looksLikeMd5(const std::string& value) {
    if (value.size() != 32U) return false;
    return std::all_of(value.begin(), value.end(), [](unsigned char character) {
        return (character >= '0' && character <= '9') ||
               (character >= 'a' && character <= 'f') ||
               (character >= 'A' && character <= 'F');
    });
}

std::string packageMetadataSuffix(const std::map<std::string, std::string>& metadata,
                                  const std::string& package) {
    const auto found = metadata.find(package);
    return found == metadata.end() ? ";package_metadata=unavailable" : ";" + found->second;
}

void recordPackageChecksum(PersistenceSnapshot& snapshot,
                           const std::map<std::string, std::string>& installedMetadata,
                           const std::string& entryKey, const std::string& absolute,
                           const std::string& package, const std::string& expected,
                           const std::string& source) {
    const std::string actual = hexDigest(absolute, EVP_md5());
    ++snapshot.packageFilesChecked;
    const std::string metadata = packageMetadataSuffix(installedMetadata, package);
    if (actual == "unreadable") {
        snapshot.packageIntegrity[entryKey] = "missing;package=" + package +
            ";source=" + source + ";expected_md5=" + expected + metadata;
        ++snapshot.packageMissing;
    } else if (actual != expected) {
        snapshot.packageIntegrity[entryKey] = "mismatch;package=" + package +
            ";source=" + source + ";expected_md5=" + expected +
            ";actual_md5=" + actual + metadata;
        ++snapshot.packageMismatches;
    } else {
        snapshot.packageIntegrity[entryKey] = "ok;package=" + package +
            ";source=" + source + ";md5=" + actual + metadata;
    }
}

void verifyPackages(PersistenceSnapshot& snapshot, std::size_t maximumLines) {
    std::map<std::string, std::string> targetPaths;
    for (const auto& [key, fingerprint] : snapshot.entries) {
        (void)fingerprint;
        const auto separator = key.find('|');
        if (separator != std::string::npos && separator + 1U < key.size()) {
            targetPaths.emplace(key.substr(separator + 1U), key);
        }
    }
    if (targetPaths.empty()) return;

    std::error_code error;
    const fs::path metadataDirectory("/var/lib/dpkg/info");
    if (!fs::is_directory(metadataDirectory, error)) {
        snapshot.packageBackend = "unavailable";
        return;
    }
    const auto installedMetadata = readInstalledPackageMetadata();
    std::map<std::string, std::string> owners;
    std::size_t lines = 0U;

    for (const auto& entry : fs::directory_iterator(
             metadataDirectory, fs::directory_options::skip_permission_denied, error)) {
        if (error || lines >= maximumLines) break;
        const fs::path path = entry.path();
        const std::string extension = path.extension().string();
        if (extension != ".list" && extension != ".md5sums" && extension != ".conffiles") continue;

        const std::string package = packageNameFromSuffix(path, extension);
        std::ifstream input(path);
        std::string line;
        while (lines < maximumLines && std::getline(input, line)) {
            ++lines;
            ++snapshot.packageMetadataLines;
            if (extension == ".list") {
                const std::string absolute = trim(line);
                const auto target = targetPaths.find(absolute);
                if (target != targetPaths.end()) owners.emplace(absolute, package);
                continue;
            }
            if (extension == ".md5sums") {
                if (line.size() < 34U) continue;
                const std::string expected = line.substr(0U, 32U);
                std::string relative = trim(line.substr(32U));
                while (!relative.empty() && relative.front() == '*') relative.erase(relative.begin());
                const std::string absolute = "/" + relative;
                const auto target = targetPaths.find(absolute);
                if (target == targetPaths.end()) continue;
                owners.emplace(absolute, package);
                recordPackageChecksum(snapshot, installedMetadata, target->second,
                                      absolute, package, expected, "md5sums");
                continue;
            }

            std::istringstream parser(line);
            std::string absolute;
            std::string expected;
            parser >> absolute >> expected;
            const auto target = targetPaths.find(absolute);
            if (target == targetPaths.end()) continue;
            owners.emplace(absolute, package);
            if (looksLikeMd5(expected)) {
                recordPackageChecksum(snapshot, installedMetadata, target->second,
                                      absolute, package, expected, "conffiles");
            } else if (snapshot.packageIntegrity.find(target->second) ==
                       snapshot.packageIntegrity.end()) {
                snapshot.packageIntegrity[target->second] =
                    "owned-unverified;package=" + package +
                    ";source=conffiles-no-hash" +
                    packageMetadataSuffix(installedMetadata, package);
            }
        }
    }

    for (const auto& [absolute, entryKey] : targetPaths) {
        if (snapshot.packageIntegrity.find(entryKey) != snapshot.packageIntegrity.end()) continue;
        const auto owner = owners.find(absolute);
        if (owner == owners.end()) {
            snapshot.packageIntegrity[entryKey] = "unowned;package=none";
        } else {
            snapshot.packageIntegrity[entryKey] = "owned-unverified;package=" + owner->second +
                ";source=dpkg-list" + packageMetadataSuffix(installedMetadata, owner->second);
        }
    }
    snapshot.packageBackend = "dpkg-md5sums+conffiles+ownership";
}

PersistenceSnapshot collectPersistence(std::size_t maximum,
                                       std::size_t maximumPackageLines) {
    PersistenceSnapshot snapshot;
    const std::vector<std::tuple<std::string, std::string, bool>> paths = {
        {"/etc/systemd/system", "systemd-system", true},
        {"/etc/systemd/user", "systemd-user", true},
        {"/usr/lib/systemd/system", "systemd-vendor", true},
        {"/usr/lib/systemd/user", "systemd-user-vendor", true},
        {"/etc/cron.d", "cron", true},
        {"/etc/cron.daily", "cron", true},
        {"/etc/cron.hourly", "cron", true},
        {"/etc/cron.weekly", "cron", true},
        {"/etc/cron.monthly", "cron", true},
        {"/etc/crontab", "cron", false},
        {"/var/spool/cron/crontabs", "user-cron", true},
        {"/etc/ssh", "ssh", true},
        {"/root/.ssh/authorized_keys", "authorized-keys", false},
        {"/etc/profile", "shell-startup", false},
        {"/etc/bash.bashrc", "shell-startup", false},
        {"/etc/profile.d", "shell-startup", true},
        {"/etc/xdg/autostart", "desktop-autostart", true},
        {"/etc/ld.so.preload", "dynamic-loader", false},
        {"/etc/ld.so.conf", "dynamic-loader", false},
        {"/etc/ld.so.conf.d", "dynamic-loader", true},
        {"/etc/pam.d", "pam", true},
        {"/etc/nsswitch.conf", "nss", false},
        {"/etc/apt/sources.list", "apt-source", false},
        {"/etc/apt/sources.list.d", "apt-source", true},
        {"/etc/apt/keyrings", "apt-trust", true},
        {"/etc/apt/trusted.gpg", "apt-trust", false},
        {"/etc/apt/trusted.gpg.d", "apt-trust", true},
        {"/usr/share/keyrings", "apt-trust", true},
        {"/var/lib/dpkg/status", "package-database", false},
        {"/usr/bin", "privileged-executable", true},
        {"/usr/sbin", "privileged-executable", true},
        {"/usr/local/bin", "privileged-executable", true},
        {"/usr/local/sbin", "privileged-executable", true}
    };
    for (const auto& [path, category, recursive] : paths) {
        scanPath(snapshot, path, category, recursive, maximum);
    }
    scanUserHomes(snapshot, maximum);
    scanAptReleaseMetadata(snapshot, maximum);
    verifyPackages(snapshot, maximumPackageLines);
    return snapshot;
}

} // namespace

PersistenceSnapshot scanPersistence(std::size_t maxEntries,
                                    std::size_t maxPackageMetadataLines) {
    using Steady = std::chrono::steady_clock;
    static PersistenceSnapshot cached;
    static Steady::time_point captured{};
    static std::size_t cachedMaximum = 0;
    static std::size_t cachedPackageMaximum = 0;
    const auto now = Steady::now();
    if (captured != Steady::time_point{} && cachedMaximum == maxEntries &&
        cachedPackageMaximum == maxPackageMetadataLines &&
        now - captured < std::chrono::seconds(30)) {
        return cached;
    }
    cached = collectPersistence(std::max<std::size_t>(1U, maxEntries),
                                std::max<std::size_t>(1U, maxPackageMetadataLines));
    captured = now;
    cachedMaximum = maxEntries;
    cachedPackageMaximum = maxPackageMetadataLines;
    return cached;
}

} // namespace rescue
