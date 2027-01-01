#include "rescue/collectors.hpp"

#include "rescue/util.hpp"

#include <charconv>
#include <cctype>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

namespace rescue {
namespace {

std::string readCommandLine(const std::string& path, std::size_t maximumBytes) {
    std::ifstream input(path, std::ios::binary);
    if (!input) return {};
    std::string value;
    value.resize(maximumBytes);
    input.read(value.data(), static_cast<std::streamsize>(value.size()));
    value.resize(static_cast<std::size_t>(input.gcount()));
    for (char& character : value) {
        if (character == '\0') character = ' ';
    }
    while (!value.empty() && value.back() == ' ') value.pop_back();
    return value;
}

} // namespace

void parseProcessStatus(std::istream& input, ProcessInfo& process) {
    std::string line;
    while (std::getline(input, line)) {
        if (line.rfind("Uid:", 0) == 0) {
            std::istringstream values(line.substr(4));
            values >> process.uid;
        } else if (line.rfind("PPid:", 0) == 0) {
            std::istringstream values(line.substr(5));
            values >> process.parentPid;
        } else if (line.rfind("TracerPid:", 0) == 0) {
            std::istringstream values(line.substr(10));
            values >> process.tracerPid;
        }
    }
}

bool parseProcessStat(std::istream& input, ProcessInfo& process) {
    std::string line;
    if (!std::getline(input, line)) return false;
    std::uint64_t start = 0U;
    if (!parseProcessStartTimeTicks(line, start)) return false;
    process.startTimeTicks = start;
    return true;
}

ProcessInfo scanProcess(int pid) {
    ProcessInfo process;
    process.pid = pid;
    if (pid <= 0) return process;
    const std::string base = "/proc/" + std::to_string(pid);
    const std::uint64_t startBefore = readProcessStartTimeTicks(pid);
    if (startBefore == 0U) return process;

    process.startTimeTicks = startBefore;
    process.name = readFirstLine(base + "/comm");
    process.exe = readLink(base + "/exe");
    process.commandLine = readCommandLine(base + "/cmdline", 4096U);
    process.netNamespace = readLink(base + "/ns/net");
    std::ifstream cgroupInput(base + "/cgroup");
    std::string cgroupLine;
    while (std::getline(cgroupInput, cgroupLine)) {
        const auto separator = cgroupLine.rfind(':');
        if (separator != std::string::npos && separator + 1U < cgroupLine.size()) {
            process.cgroup = cgroupLine.substr(separator + 1U);
            if (!process.cgroup.empty()) break;
        }
    }
    std::ifstream status(base + "/status");
    parseProcessStatus(status, process);

    const std::uint64_t startAfter = readProcessStartTimeTicks(pid);
    if (!processGenerationStable(startBefore, startBefore, startAfter)) {
        ProcessInfo incomplete;
        incomplete.pid = pid;
        return incomplete;
    }
    return process;
}

std::map<int, ProcessInfo> scanProcesses() {
    std::map<int, ProcessInfo> result;
    DIR* directory = ::opendir("/proc");
    if (!directory) return result;

    while (dirent* entry = ::readdir(directory)) {
        if (!std::isdigit(static_cast<unsigned char>(entry->d_name[0]))) continue;
        char* end = nullptr;
        const long pidValue = std::strtol(entry->d_name, &end, 10);
        if (!end || *end != '\0' || pidValue <= 0 || pidValue > 1'000'000'000L) continue;

        const int pid = static_cast<int>(pidValue);
        result.emplace(pid, scanProcess(pid));
    }
    ::closedir(directory);
    return result;
}

std::set<int> procPidSet(const std::map<int, ProcessInfo>& processes) {
    std::set<int> result;
    for (const auto& [pid, process] : processes) {
        (void)process;
        result.insert(pid);
    }
    return result;
}

} // namespace rescue
