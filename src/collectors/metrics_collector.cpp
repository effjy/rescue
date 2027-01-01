#include "rescue/collectors.hpp"

#include "rescue/util.hpp"

#include <algorithm>
#include <fstream>
#include <sstream>
#include <sys/statvfs.h>
#include <unistd.h>

namespace rescue {

std::pair<unsigned long long, unsigned long long> readCpuTimes() {
    std::ifstream input("/proc/stat");
    std::string cpu;
    unsigned long long user = 0;
    unsigned long long nice = 0;
    unsigned long long system = 0;
    unsigned long long idle = 0;
    unsigned long long ioWait = 0;
    unsigned long long irq = 0;
    unsigned long long softIrq = 0;
    unsigned long long steal = 0;
    input >> cpu >> user >> nice >> system >> idle >> ioWait >> irq >> softIrq >> steal;
    const unsigned long long idleAll = idle + ioWait;
    const unsigned long long total = user + nice + system + idle + ioWait + irq + softIrq + steal;
    return {total, idleAll};
}

std::pair<unsigned long long, unsigned long long> readNetworkBytes() {
    std::ifstream input("/proc/net/dev");
    std::string line;
    std::getline(input, line);
    std::getline(input, line);

    unsigned long long receiveTotal = 0;
    unsigned long long transmitTotal = 0;
    while (std::getline(input, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string interfaceName = trim(line.substr(0, colon));
        if (interfaceName == "lo") continue;

        std::istringstream fields(line.substr(colon + 1));
        unsigned long long receive = 0;
        unsigned long long transmit = 0;
        unsigned long long discard = 0;
        fields >> receive;
        for (int index = 0; index < 7; ++index) fields >> discard;
        fields >> transmit;
        receiveTotal += receive;
        transmitTotal += transmit;
    }
    return {receiveTotal, transmitTotal};
}

Metrics readMetrics(const std::map<int, ProcessInfo>& processes, const SocketSnapshot& sockets,
                    int moduleCount, int mountCount, double elapsedSeconds,
                    unsigned long long& previousCpuTotal, unsigned long long& previousCpuIdle,
                    unsigned long long& previousRx, unsigned long long& previousTx) {
    Metrics metrics;

    const auto [cpuTotal, cpuIdle] = readCpuTimes();
    if (previousCpuTotal > 0 && cpuTotal > previousCpuTotal) {
        const auto totalDelta = cpuTotal - previousCpuTotal;
        const auto idleDelta = cpuIdle - previousCpuIdle;
        metrics.cpuPercent = 100.0 * static_cast<double>(totalDelta - idleDelta) /
                             static_cast<double>(totalDelta);
    }
    previousCpuTotal = cpuTotal;
    previousCpuIdle = cpuIdle;

    std::ifstream memory("/proc/meminfo");
    std::string line;
    long long total = 0;
    long long available = 0;
    while (std::getline(memory, line)) {
        std::istringstream fields(line);
        std::string key;
        long long value = 0;
        if (!(fields >> key >> value)) continue;
        if (key == "MemTotal:") total = value;
        else if (key == "MemAvailable:") available = value;
    }
    metrics.memoryTotalKb = total;
    metrics.memoryUsedKb = std::max<long long>(0, total - available);
    if (total > 0) {
        metrics.memoryPercent = 100.0 * static_cast<double>(metrics.memoryUsedKb) /
                                static_cast<double>(total);
    }

    struct statvfs filesystem{};
    if (::statvfs("/", &filesystem) == 0 && filesystem.f_blocks > 0) {
        const double used = static_cast<double>(filesystem.f_blocks - filesystem.f_bfree);
        metrics.diskPercent = 100.0 * used / static_cast<double>(filesystem.f_blocks);
    }

    double loads[3]{};
    if (::getloadavg(loads, 3) == 3) {
        metrics.load1 = loads[0];
        metrics.load5 = loads[1];
        metrics.load15 = loads[2];
    }

    std::ifstream uptime("/proc/uptime");
    double uptimeSeconds = 0.0;
    uptime >> uptimeSeconds;
    metrics.uptimeSeconds = static_cast<long long>(uptimeSeconds);

    const auto [receive, transmit] = readNetworkBytes();
    if (previousRx > 0 && elapsedSeconds > 0.0) {
        if (receive >= previousRx) {
            metrics.netInBytesPerSec = static_cast<double>(receive - previousRx) / elapsedSeconds;
        }
        if (transmit >= previousTx) {
            metrics.netOutBytesPerSec = static_cast<double>(transmit - previousTx) / elapsedSeconds;
        }
    }
    previousRx = receive;
    previousTx = transmit;

    metrics.processCount = static_cast<int>(processes.size());
    metrics.rootProcessCount = static_cast<int>(std::count_if(
        processes.begin(), processes.end(), [](const auto& item) { return item.second.uid == 0; }));
    metrics.listenerCount = static_cast<int>(sockets.listeners.size());
    metrics.establishedCount = sockets.established;
    metrics.moduleCount = moduleCount;
    metrics.mountCount = mountCount;
    metrics.kernelTaint = readKernelTaint();
    return metrics;
}

} // namespace rescue
