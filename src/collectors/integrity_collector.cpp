#include "rescue/collectors.hpp"

#include "rescue/util.hpp"

#include <fstream>
#include <sstream>
#include <vector>

namespace rescue {

std::set<std::string> parseModules(std::istream& input) {
    std::set<std::string> result;
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string name;
        if (fields >> name) result.insert(name);
    }
    return result;
}

std::set<std::string> scanModules() {
    std::ifstream input("/proc/modules");
    return parseModules(input);
}

std::set<std::string> parseMounts(std::istream& input) {
    std::set<std::string> result;
    std::string device;
    std::string mountpoint;
    std::string filesystem;
    std::string options;
    int dump = 0;
    int pass = 0;
    while (input >> device >> mountpoint >> filesystem >> options >> dump >> pass) {
        result.insert(mountpoint + " [" + filesystem + "] <- " + device);
    }
    return result;
}

std::set<std::string> scanMounts() {
    std::ifstream input("/proc/self/mounts");
    return parseMounts(input);
}

std::map<std::string, std::string> scanSysctls() {
    const std::vector<std::pair<std::string, std::string>> paths = {
        {"kernel.kptr_restrict", "/proc/sys/kernel/kptr_restrict"},
        {"kernel.dmesg_restrict", "/proc/sys/kernel/dmesg_restrict"},
        {"kernel.perf_event_paranoid", "/proc/sys/kernel/perf_event_paranoid"},
        {"kernel.yama.ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope"},
        {"kernel.modules_disabled", "/proc/sys/kernel/modules_disabled"},
        {"fs.protected_hardlinks", "/proc/sys/fs/protected_hardlinks"},
        {"fs.protected_symlinks", "/proc/sys/fs/protected_symlinks"},
    };

    std::map<std::string, std::string> result;
    for (const auto& [name, path] : paths) {
        const std::string value = readFirstLine(path);
        result[name] = value.empty() ? "unavailable" : value;
    }
    return result;
}

std::map<std::string, std::string> scanCriticalFiles() {
    const std::vector<std::string> paths = {
        "/etc/passwd",
        "/etc/group",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/ld.so.preload",
        "/etc/ssh/sshd_config",
        "/etc/crontab",
        "/etc/profile",
        "/etc/bash.bashrc",
        "/usr/bin/sudo",
        "/usr/bin/ss",
        "/usr/bin/ps",
        "/usr/bin/ls",
    };

    std::map<std::string, std::string> result;
    for (const auto& path : paths) result[path] = fileFingerprint(path);
    return result;
}

int readKernelTaint() {
    const std::string value = readFirstLine("/proc/sys/kernel/tainted");
    if (value.empty()) return -1;
    try {
        return std::stoi(value);
    } catch (...) {
        return -1;
    }
}

} // namespace rescue
