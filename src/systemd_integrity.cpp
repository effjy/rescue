#include "rescue/systemd_integrity.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <map>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace rescue {
namespace {

std::string joinRoot(const std::string& root, const std::string& path) {
    if (root.empty() || root == "/") return path;
    if (!root.empty() && root.back() == '/') return root.substr(0, root.size() - 1U) + path;
    return root + path;
}

bool regularFile(const std::string& path) {
    struct stat status{};
    return ::stat(path.c_str(), &status) == 0 && S_ISREG(status.st_mode);
}

std::string trim(const std::string& value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    const auto last = value.find_last_not_of(" \t\r\n");
    return value.substr(first, last - first + 1U);
}

bool readLines(const std::string& path, std::vector<std::string>& lines, std::string& error) {
    std::ifstream input(path);
    if (!input) {
        error = "could not open " + path;
        return false;
    }
    std::string line;
    while (std::getline(input, line)) {
        if (line.size() > 64U * 1024U) {
            error = "systemd line exceeds 64 KiB in " + path;
            return false;
        }
        lines.push_back(line);
        if (lines.size() > 10000U) {
            error = "systemd file exceeds 10,000 lines: " + path;
            return false;
        }
    }
    if (!input.eof()) {
        error = "read failure for " + path;
        return false;
    }
    return true;
}

std::vector<std::string> execStartValues(const std::vector<std::string>& lines) {
    std::vector<std::string> result;
    bool service = false;
    for (const auto& raw : lines) {
        const std::string line = trim(raw);
        if (line.empty() || line.front() == '#' || line.front() == ';') continue;
        if (line.front() == '[' && line.back() == ']') {
            service = line == "[Service]";
            continue;
        }
        if (!service) continue;
        constexpr const char* prefix = "ExecStart=";
        if (line.rfind(prefix, 0U) == 0U) result.push_back(trim(line.substr(10U)));
    }
    return result;
}

std::vector<std::string> splitWords(const std::string& value) {
    std::istringstream stream(value);
    std::vector<std::string> words;
    std::string word;
    while (stream >> word) words.push_back(word);
    return words;
}

bool containsUnsafeShellSyntax(const std::string& value) {
    return value.find_first_of(";|&><$`(){}[]*?~\\\"'") != std::string::npos;
}

bool isKnownLegacyCommand(const std::string& command, const std::string& bindir) {
    if (command.empty() || containsUnsafeShellSyntax(command)) return false;
    const auto words = splitWords(command);
    if (words.empty()) return false;
    const std::string expected = bindir + "/rescue-collector";
    if (words.front() != expected) return false;

    const std::vector<std::string> base{
        expected, "--socket", "/run/rescue/collector.sock", "--socket-group", "rescue",
        "--socket-mode", "0660", "--network-backend", "auto"};
    if (words == base) return true;

    std::vector<std::string> field = base;
    field.insert(field.end(), {"--memory-map-record-limit", "16384",
                               "--memory-map-per-process", "512"});
    return words == field;
}

std::vector<std::string> listConfFiles(const std::string& directory) {
    std::vector<std::string> result;
    DIR* handle = ::opendir(directory.c_str());
    if (handle == nullptr) return result;
    while (const dirent* entry = ::readdir(handle)) {
        const std::string name = entry->d_name;
        if (name == "." || name == ".." || name.size() < 6U ||
            name.substr(name.size() - 5U) != ".conf") continue;
        const std::string path = directory + "/" + name;
        result.push_back(path);
    }
    ::closedir(handle);
    std::sort(result.begin(), result.end());
    return result;
}

std::vector<std::string> unitCandidates(const std::string& root, const std::string& name) {
    return {
        joinRoot(root, "/etc/systemd/system/" + name),
        joinRoot(root, "/run/systemd/system/" + name),
        joinRoot(root, "/usr/local/lib/systemd/system/" + name),
        joinRoot(root, "/usr/lib/systemd/system/" + name),
        joinRoot(root, "/lib/systemd/system/" + name)};
}

std::vector<std::string> dropInDirectories(const std::string& root) {
    // Low to high precedence. A higher-precedence file with the same basename masks
    // the lower one, matching systemd's drop-in selection before lexical ordering.
    return {
        joinRoot(root, "/lib/systemd/system/rescue-collector.service.d"),
        joinRoot(root, "/usr/lib/systemd/system/rescue-collector.service.d"),
        joinRoot(root, "/usr/local/lib/systemd/system/rescue-collector.service.d"),
        joinRoot(root, "/run/systemd/system/rescue-collector.service.d"),
        joinRoot(root, "/etc/systemd/system/rescue-collector.service.d")};
}

std::vector<std::string> effectiveDropInFiles(const std::string& root) {
    std::map<std::string, std::string> selected;
    for (const auto& directory : dropInDirectories(root)) {
        for (const auto& path : listConfFiles(directory)) {
            const auto slash = path.find_last_of('/');
            const std::string basename = slash == std::string::npos ? path : path.substr(slash + 1U);
            selected[basename] = path;
        }
    }
    std::vector<std::string> result;
    result.reserve(selected.size());
    for (const auto& item : selected) result.push_back(item.second);
    return result;
}

std::string firstExisting(const std::vector<std::string>& candidates) {
    for (const auto& path : candidates) if (regularFile(path)) return path;
    return {};
}

bool writeAtomic(const std::string& path, const std::vector<std::string>& lines,
                 mode_t mode, std::string& error) {
    const std::string temporary = path + ".rescue-alpha7.tmp." + std::to_string(::getpid());
    {
        std::ofstream output(temporary, std::ios::trunc);
        if (!output) { error = "could not create " + temporary; return false; }
        for (const auto& line : lines) output << line << '\n';
        output.flush();
        if (!output) { error = "write failure for " + temporary; ::unlink(temporary.c_str()); return false; }
    }
    if (::chmod(temporary.c_str(), mode & 0777U) != 0) {
        error = "chmod failed for " + temporary + ": " + std::strerror(errno);
        ::unlink(temporary.c_str());
        return false;
    }
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        error = "rename failed for " + path + ": " + std::strerror(errno);
        ::unlink(temporary.c_str());
        return false;
    }
    return true;
}

} // namespace

SystemdIntegrityReport inspectSystemdIntegrity(const std::string& root,
                                               const std::string& bindir) {
    SystemdIntegrityReport report;
    report.root = root.empty() ? "/" : root;
    report.unitPath = firstExisting(unitCandidates(report.root, "rescue-collector.service"));
    report.socketUnitPath = firstExisting(unitCandidates(report.root, "rescue-collector.socket"));
    report.serviceUnitFound = !report.unitPath.empty();
    report.socketUnitFound = !report.socketUnitPath.empty();

    if (report.serviceUnitFound) {
        std::vector<std::string> lines;
        std::string error;
        if (!readLines(report.unitPath, lines, error)) {
            report.errors.push_back(error);
        } else {
            const auto values = execStartValues(lines);
            for (const auto& value : values) if (!value.empty()) report.unitExecStart = value;
            report.effectiveExecStart = report.unitExecStart;
        }
    }

    for (const auto& path : effectiveDropInFiles(report.root)) {
            SystemdDropInFinding finding;
            finding.path = path;
            struct stat dropInStatus{};
            if (::lstat(path.c_str(), &dropInStatus) != 0 || !S_ISREG(dropInStatus.st_mode)) {
                report.errors.push_back("drop-in is not a regular file: " + path);
                report.hasUnknownConflict = true;
                report.dropIns.push_back(std::move(finding));
                continue;
            }
            std::vector<std::string> lines;
            std::string error;
            if (!readLines(path, lines, error)) {
                report.errors.push_back(error);
                continue;
            }
            finding.execStartValues = execStartValues(lines);
            finding.containsExecStart = !finding.execStartValues.empty();
            finding.resetsExecStart = std::find(finding.execStartValues.begin(),
                                                finding.execStartValues.end(), "") !=
                                      finding.execStartValues.end();
            std::string replacement;
            for (const auto& value : finding.execStartValues) if (!value.empty()) replacement = value;
            if (!replacement.empty()) {
                finding.knownLegacyOverride = finding.resetsExecStart &&
                    isKnownLegacyCommand(replacement, bindir);
                report.effectiveExecStart = replacement;
                if (finding.knownLegacyOverride) report.hasKnownLegacyConflict = true;
                else report.hasUnknownConflict = true;
            } else if (finding.containsExecStart) {
                report.hasUnknownConflict = true;
            }
            report.dropIns.push_back(std::move(finding));
    }

    const std::string expectedBinary = bindir + "/rescue-collector";
    const auto words = splitWords(report.effectiveExecStart);
    report.expectedCollectorBinaryPresent = !words.empty() && words.front() == expectedBinary;
    for (std::size_t index = 1U; index + 1U < words.size(); ++index) {
        if (words[index] == "--idle-exit-ms" && words[index + 1U] == "1000") {
            report.requiredIdleExitPresent = true;
            break;
        }
    }
    return report;
}

bool migrateKnownLegacySystemdOverrides(const std::string& root,
                                        const std::string& bindir,
                                        const std::string& backupTag,
                                        std::vector<std::string>& actions,
                                        std::string& error) {
    const SystemdIntegrityReport initial = inspectSystemdIntegrity(root, bindir);
    if (initial.hasUnknownConflict) {
        for (const auto& item : initial.dropIns) {
            if (!item.containsExecStart || item.knownLegacyOverride) continue;
            error = "unknown lifecycle-conflicting ExecStart override: " + item.path;
            return false;
        }
        error = "unknown lifecycle-conflicting systemd override";
        return false;
    }

    for (const auto& item : initial.dropIns) {
        if (!item.knownLegacyOverride) continue;
        std::vector<std::string> lines;
        if (!readLines(item.path, lines, error)) return false;
        struct stat status{};
        if (::lstat(item.path.c_str(), &status) != 0 || !S_ISREG(status.st_mode)) {
            error = "override changed before migration: " + item.path;
            return false;
        }
        std::string backup = item.path + ".rescue-alpha7-backup-" + backupTag;
        unsigned int suffix = 0U;
        while (::access(backup.c_str(), F_OK) == 0) {
            ++suffix;
            backup = item.path + ".rescue-alpha7-backup-" + backupTag + "-" +
                     std::to_string(suffix);
        }
        {
            std::ifstream source(item.path, std::ios::binary);
            std::ofstream target(backup, std::ios::binary | std::ios::trunc);
            if (!source || !target) { error = "could not back up " + item.path; return false; }
            target << source.rdbuf();
            target.flush();
            if (!target) { error = "backup write failed for " + backup; return false; }
        }
        if (::chmod(backup.c_str(), status.st_mode & 0777U) != 0) {
            error = "chmod failed for backup " + backup + ": " + std::strerror(errno);
            return false;
        }

        std::vector<std::string> migrated;
        bool service = false;
        for (const auto& raw : lines) {
            const std::string line = trim(raw);
            if (!line.empty() && line.front() == '[' && line.back() == ']') {
                service = line == "[Service]";
                migrated.push_back(raw);
                continue;
            }
            if (service && line.rfind("ExecStart=", 0U) == 0U) continue;
            migrated.push_back(raw);
        }
        if (!writeAtomic(item.path, migrated, status.st_mode, error)) return false;
        actions.push_back("backed up " + item.path + " to " + backup +
                          " and removed only legacy ExecStart directives");
    }
    return true;
}

} // namespace rescue
