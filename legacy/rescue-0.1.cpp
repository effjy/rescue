#include <ncurses.h>
#include <openssl/evp.h>

#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cctype>
#include <cmath>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <pwd.h>
#include <set>
#include <sstream>
#include <string>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

std::atomic<bool> g_stop{false};

void handleSignal(int) { g_stop = true; }

enum class Severity { Info = 0, Low = 1, Medium = 2, High = 3 };

const char* severityName(Severity s) {
    switch (s) {
        case Severity::Info: return "INFO";
        case Severity::Low: return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High: return "HIGH";
    }
    return "UNKNOWN";
}

int severityColor(Severity s) {
    switch (s) {
        case Severity::Info: return 6;
        case Severity::Low: return 2;
        case Severity::Medium: return 3;
        case Severity::High: return 4;
    }
    return 1;
}

struct Event {
    std::time_t timestamp{};
    Severity severity{Severity::Info};
    std::string category;
    std::string message;
};

struct Finding {
    Severity severity{Severity::Low};
    std::string category;
    std::string message;
    std::time_t firstSeen{};
    std::time_t lastSeen{};
    bool active{true};
};

struct ProcessInfo {
    int pid{-1};
    int uid{-1};
    int tracerPid{0};
    std::string name;
    std::string exe;
};

struct SocketSnapshot {
    std::set<std::string> listeners;
    std::set<std::string> remotes;
    int established{0};
};

struct Metrics {
    double cpuPercent{0.0};
    double memoryPercent{0.0};
    double diskPercent{0.0};
    double load1{0.0};
    double load5{0.0};
    double load15{0.0};
    double netInBytesPerSec{0.0};
    double netOutBytesPerSec{0.0};
    long long memoryUsedKb{0};
    long long memoryTotalKb{0};
    long long uptimeSeconds{0};
    int processCount{0};
    int rootProcessCount{0};
    int listenerCount{0};
    int establishedCount{0};
    int moduleCount{0};
    int mountCount{0};
    int kernelTaint{0};
};

struct Baseline {
    std::set<std::string> listeners;
    std::set<std::string> remotes;
    std::set<std::string> modules;
    std::set<std::string> mounts;
    std::set<std::string> processExecutables;
    std::map<std::string, std::string> criticalHashes;
    std::map<std::string, std::string> sysctls;
    int kernelTaint{0};
};

struct Options {
    int calibrationSeconds{30};
    int refreshMs{250};
    std::string reportDirectory{"."};
    bool color{true};
};

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return "";
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

std::string readFirstLine(const std::string& path) {
    std::ifstream in(path);
    std::string line;
    if (in && std::getline(in, line)) return trim(line);
    return "";
}

std::string readLink(const std::string& path) {
    std::vector<char> buffer(4096);
    const ssize_t n = ::readlink(path.c_str(), buffer.data(), buffer.size() - 1);
    if (n < 0) return "";
    buffer[static_cast<std::size_t>(n)] = '\0';
    return std::string(buffer.data());
}

std::string timeString(std::time_t t, const char* format = "%H:%M:%S") {
    std::tm tm{};
    localtime_r(&t, &tm);
    char buf[64]{};
    std::strftime(buf, sizeof(buf), format, &tm);
    return buf;
}

std::string nowFileStamp() {
    return timeString(std::time(nullptr), "%Y%m%d-%H%M%S");
}

std::string humanBytes(double value) {
    static const char* units[] = {"B/s", "KB/s", "MB/s", "GB/s", "TB/s"};
    int unit = 0;
    while (value >= 1024.0 && unit < 4) {
        value /= 1024.0;
        ++unit;
    }
    std::ostringstream out;
    out << std::fixed << std::setprecision(value >= 100.0 ? 0 : (value >= 10.0 ? 1 : 2))
        << value << ' ' << units[unit];
    return out.str();
}

std::string humanDuration(long long seconds) {
    const long long days = seconds / 86400;
    seconds %= 86400;
    const long long hours = seconds / 3600;
    seconds %= 3600;
    const long long minutes = seconds / 60;
    seconds %= 60;
    std::ostringstream out;
    if (days > 0) out << days << "d ";
    out << std::setfill('0') << std::setw(2) << hours << ':'
        << std::setw(2) << minutes << ':' << std::setw(2) << seconds;
    return out.str();
}

std::string htmlEscape(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    for (char c : input) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out += c; break;
        }
    }
    return out;
}

std::string sha256File(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return "unreadable";

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "hash-error";
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int digestLen = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1;
    std::vector<char> buffer(64 * 1024);
    while (ok && in) {
        in.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const std::streamsize count = in.gcount();
        if (count > 0) {
            ok = EVP_DigestUpdate(ctx, buffer.data(), static_cast<std::size_t>(count)) == 1;
        }
    }
    if (ok) ok = EVP_DigestFinal_ex(ctx, digest, &digestLen) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return "hash-error";

    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (unsigned int i = 0; i < digestLen; ++i) out << std::setw(2) << static_cast<int>(digest[i]);
    return out.str();
}

std::string fileFingerprint(const std::string& path) {
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) return "missing";
    std::ostringstream meta;
    meta << "mode=" << std::oct << (st.st_mode & 07777) << std::dec
         << ";uid=" << st.st_uid << ";gid=" << st.st_gid
         << ";size=" << st.st_size << ";mtime=" << st.st_mtime;
    if (S_ISREG(st.st_mode)) meta << ";sha256=" << sha256File(path);
    else if (S_ISLNK(st.st_mode)) meta << ";target=" << readLink(path);
    else meta << ";type=other";
    return meta.str();
}

std::set<std::string> scanModules() {
    std::set<std::string> result;
    std::ifstream in("/proc/modules");
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string name;
        if (iss >> name) result.insert(name);
    }
    return result;
}

std::set<std::string> scanMounts() {
    std::set<std::string> result;
    std::ifstream in("/proc/self/mounts");
    std::string device, mountpoint, fs, options;
    int dump = 0, pass = 0;
    while (in >> device >> mountpoint >> fs >> options >> dump >> pass) {
        result.insert(mountpoint + " [" + fs + "] <- " + device);
    }
    return result;
}

std::map<int, ProcessInfo> scanProcesses() {
    std::map<int, ProcessInfo> result;
    DIR* dir = ::opendir("/proc");
    if (!dir) return result;

    while (dirent* entry = ::readdir(dir)) {
        if (!std::isdigit(static_cast<unsigned char>(entry->d_name[0]))) continue;
        char* end = nullptr;
        long pidLong = std::strtol(entry->d_name, &end, 10);
        if (!end || *end != '\0' || pidLong <= 0 || pidLong > 1'000'000'000L) continue;
        const int pid = static_cast<int>(pidLong);
        const std::string base = "/proc/" + std::to_string(pid);

        ProcessInfo info;
        info.pid = pid;
        info.name = readFirstLine(base + "/comm");
        info.exe = readLink(base + "/exe");

        std::ifstream status(base + "/status");
        std::string line;
        while (std::getline(status, line)) {
            if (line.rfind("Uid:", 0) == 0) {
                std::istringstream iss(line.substr(4));
                iss >> info.uid;
            } else if (line.rfind("TracerPid:", 0) == 0) {
                std::istringstream iss(line.substr(10));
                iss >> info.tracerPid;
            }
        }
        result.emplace(pid, std::move(info));
    }
    ::closedir(dir);
    return result;
}

std::set<int> procPidSet(const std::map<int, ProcessInfo>& processes) {
    std::set<int> result;
    for (const auto& [pid, _] : processes) result.insert(pid);
    return result;
}

std::set<int> psPidSet() {
    std::set<int> result;
    FILE* pipe = ::popen("LC_ALL=C /usr/bin/ps -e -o pid= 2>/dev/null", "r");
    if (!pipe) return result;
    char buffer[256];
    while (std::fgets(buffer, sizeof(buffer), pipe)) {
        char* end = nullptr;
        const long pid = std::strtol(buffer, &end, 10);
        if (pid > 0 && pid < 1'000'000'000L) result.insert(static_cast<int>(pid));
    }
    ::pclose(pipe);
    return result;
}

std::string decodeIpv4(const std::string& hex) {
    if (hex.size() != 8) return hex;
    unsigned int value = 0;
    std::istringstream iss(hex);
    iss >> std::hex >> value;
    std::ostringstream out;
    out << (value & 0xff) << '.' << ((value >> 8) & 0xff) << '.'
        << ((value >> 16) & 0xff) << '.' << ((value >> 24) & 0xff);
    return out.str();
}

std::string decodeIpv6(const std::string& hex) {
    if (hex.size() != 32) return hex;
    std::array<unsigned char, 16> bytes{};
    try {
        for (std::size_t word = 0; word < 4; ++word) {
            const std::string chunk = hex.substr(word * 8, 8);
            const unsigned long value = std::stoul(chunk, nullptr, 16);
            bytes[word * 4 + 0] = static_cast<unsigned char>(value & 0xffU);
            bytes[word * 4 + 1] = static_cast<unsigned char>((value >> 8U) & 0xffU);
            bytes[word * 4 + 2] = static_cast<unsigned char>((value >> 16U) & 0xffU);
            bytes[word * 4 + 3] = static_cast<unsigned char>((value >> 24U) & 0xffU);
        }
    } catch (...) {
        return hex;
    }
    char output[INET6_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET6, bytes.data(), output, sizeof(output)) == nullptr) return hex;
    return output;
}

std::string endpointFromProc(const std::string& token, bool ipv6) {
    const auto colon = token.find(':');
    if (colon == std::string::npos) return token;
    const std::string ipHex = token.substr(0, colon);
    const std::string portHex = token.substr(colon + 1);
    unsigned int port = 0;
    std::istringstream portStream(portHex);
    portStream >> std::hex >> port;
    const std::string ip = ipv6 ? decodeIpv6(ipHex) : decodeIpv4(ipHex);
    return (ipv6 ? "[" + ip + "]" : ip) + ":" + std::to_string(port);
}

void scanSocketFile(const std::string& path, const std::string& proto, bool ipv6, bool datagram,
                    SocketSnapshot& snapshot) {
    std::ifstream in(path);
    std::string line;
    std::getline(in, line); // header
    while (std::getline(in, line)) {
        std::istringstream iss(line);
        std::string sl, local, remote, state;
        if (!(iss >> sl >> local >> remote >> state)) continue;
        const std::string localEp = endpointFromProc(local, ipv6);
        const std::string remoteEp = endpointFromProc(remote, ipv6);
        if (state == "0A" || (datagram && state == "07")) {
            snapshot.listeners.insert(proto + " " + localEp);
        } else if (state == "01") {
            ++snapshot.established;
            snapshot.remotes.insert(proto + " " + localEp + " -> " + remoteEp);
        }
    }
}

SocketSnapshot scanSockets() {
    SocketSnapshot result;
    scanSocketFile("/proc/net/tcp", "tcp4", false, false, result);
    scanSocketFile("/proc/net/tcp6", "tcp6", true, false, result);
    scanSocketFile("/proc/net/udp", "udp4", false, true, result);
    scanSocketFile("/proc/net/udp6", "udp6", true, true, result);
    return result;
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
    try { return std::stoi(value); } catch (...) { return -1; }
}

std::pair<unsigned long long, unsigned long long> readCpuTimes() {
    std::ifstream in("/proc/stat");
    std::string cpu;
    unsigned long long user = 0, nice = 0, system = 0, idle = 0, iowait = 0;
    unsigned long long irq = 0, softirq = 0, steal = 0;
    in >> cpu >> user >> nice >> system >> idle >> iowait >> irq >> softirq >> steal;
    const unsigned long long idleAll = idle + iowait;
    const unsigned long long total = user + nice + system + idle + iowait + irq + softirq + steal;
    return {total, idleAll};
}

std::pair<unsigned long long, unsigned long long> readNetworkBytes() {
    std::ifstream in("/proc/net/dev");
    std::string line;
    std::getline(in, line);
    std::getline(in, line);
    unsigned long long rxTotal = 0, txTotal = 0;
    while (std::getline(in, line)) {
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        const std::string iface = trim(line.substr(0, colon));
        if (iface == "lo") continue;
        std::istringstream iss(line.substr(colon + 1));
        unsigned long long rx = 0, tx = 0, discard = 0;
        iss >> rx;
        for (int i = 0; i < 7; ++i) iss >> discard;
        iss >> tx;
        rxTotal += rx;
        txTotal += tx;
    }
    return {rxTotal, txTotal};
}

Metrics readMetrics(const std::map<int, ProcessInfo>& processes, const SocketSnapshot& sockets,
                    int moduleCount, int mountCount, double elapsedSeconds,
                    unsigned long long& prevCpuTotal, unsigned long long& prevCpuIdle,
                    unsigned long long& prevRx, unsigned long long& prevTx) {
    Metrics m;

    const auto [cpuTotal, cpuIdle] = readCpuTimes();
    if (prevCpuTotal > 0 && cpuTotal > prevCpuTotal) {
        const auto totalDelta = cpuTotal - prevCpuTotal;
        const auto idleDelta = cpuIdle - prevCpuIdle;
        m.cpuPercent = 100.0 * static_cast<double>(totalDelta - idleDelta) / static_cast<double>(totalDelta);
    }
    prevCpuTotal = cpuTotal;
    prevCpuIdle = cpuIdle;

    std::ifstream mem("/proc/meminfo");
    std::string memLine;
    long long total = 0, available = 0;
    while (std::getline(mem, memLine)) {
        std::istringstream line(memLine);
        std::string key;
        long long value = 0;
        if (!(line >> key >> value)) continue;
        if (key == "MemTotal:") total = value;
        else if (key == "MemAvailable:") available = value;
    }
    m.memoryTotalKb = total;
    m.memoryUsedKb = std::max<long long>(0, total - available);
    if (total > 0) m.memoryPercent = 100.0 * static_cast<double>(m.memoryUsedKb) / static_cast<double>(total);

    struct statvfs vfs{};
    if (::statvfs("/", &vfs) == 0 && vfs.f_blocks > 0) {
        const double used = static_cast<double>(vfs.f_blocks - vfs.f_bfree);
        m.diskPercent = 100.0 * used / static_cast<double>(vfs.f_blocks);
    }

    double loads[3]{};
    if (::getloadavg(loads, 3) == 3) {
        m.load1 = loads[0]; m.load5 = loads[1]; m.load15 = loads[2];
    }

    std::ifstream uptime("/proc/uptime");
    double up = 0.0;
    uptime >> up;
    m.uptimeSeconds = static_cast<long long>(up);

    const auto [rx, tx] = readNetworkBytes();
    if (prevRx > 0 && elapsedSeconds > 0.0) {
        if (rx >= prevRx) m.netInBytesPerSec = static_cast<double>(rx - prevRx) / elapsedSeconds;
        if (tx >= prevTx) m.netOutBytesPerSec = static_cast<double>(tx - prevTx) / elapsedSeconds;
    }
    prevRx = rx;
    prevTx = tx;

    m.processCount = static_cast<int>(processes.size());
    m.rootProcessCount = static_cast<int>(std::count_if(processes.begin(), processes.end(),
        [](const auto& item) { return item.second.uid == 0; }));
    m.listenerCount = static_cast<int>(sockets.listeners.size());
    m.establishedCount = sockets.established;
    m.moduleCount = moduleCount;
    m.mountCount = mountCount;
    m.kernelTaint = readKernelTaint();
    return m;
}

bool containsAny(const std::string& text, const std::vector<std::string>& needles) {
    return std::any_of(needles.begin(), needles.end(), [&](const std::string& needle) {
        return text.find(needle) != std::string::npos;
    });
}

bool isSuspiciousExecutablePath(const std::string& path) {
    if (path.empty()) return false;
    return containsAny(path, {"/tmp/", "/var/tmp/", "/dev/shm/", " (deleted)", "/memfd:"});
}

std::string setDifferenceSummary(const std::set<int>& a, const std::set<int>& b) {
    std::vector<int> diff;
    std::set_difference(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(diff));
    std::ostringstream out;
    for (std::size_t i = 0; i < diff.size() && i < 8; ++i) {
        if (i) out << ',';
        out << diff[i];
    }
    if (diff.size() > 8) out << ",...";
    return out.str();
}

class InotifyWatcher {
public:
    InotifyWatcher() {
        fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (fd_ < 0) return;
        const std::vector<std::string> paths = {
            "/etc", "/usr/local/bin", "/usr/local/sbin", "/tmp", "/var/tmp", "/dev/shm"
        };
        constexpr uint32_t mask = IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO |
                                  IN_CLOSE_WRITE | IN_ATTRIB;
        for (const auto& path : paths) {
            const int wd = ::inotify_add_watch(fd_, path.c_str(), mask);
            if (wd >= 0) watches_[wd] = path;
        }
    }

    ~InotifyWatcher() {
        if (fd_ >= 0) ::close(fd_);
    }

    bool available() const { return fd_ >= 0; }
    std::size_t watchCount() const { return watches_.size(); }

    struct Change { std::string path; uint32_t mask; };

    std::vector<Change> poll() {
        std::vector<Change> changes;
        if (fd_ < 0) return changes;
        alignas(inotify_event) char buffer[16 * 1024];
        while (true) {
            const ssize_t count = ::read(fd_, buffer, sizeof(buffer));
            if (count < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                break;
            }
            if (count == 0) break;
            ssize_t offset = 0;
            while (offset < count) {
                const auto* ev = reinterpret_cast<const inotify_event*>(buffer + offset);
                auto it = watches_.find(ev->wd);
                if (it != watches_.end()) {
                    std::string path = it->second;
                    if (ev->len > 0 && ev->name[0] != '\0') path += "/" + std::string(ev->name);
                    changes.push_back({path, ev->mask});
                }
                offset += static_cast<ssize_t>(sizeof(inotify_event) + ev->len);
            }
        }
        return changes;
    }

private:
    int fd_{-1};
    std::map<int, std::string> watches_;
};

class RescueApp {
public:
    explicit RescueApp(Options options)
        : options_(std::move(options)), startedAt_(Clock::now()), calibrationEnds_(startedAt_ + std::chrono::seconds(options_.calibrationSeconds)),
          lastMetricsAt_(startedAt_), lastProcessScan_(startedAt_ - std::chrono::seconds(2)),
          lastSocketScan_(startedAt_ - std::chrono::seconds(3)), lastIntegrityScan_(startedAt_ - std::chrono::seconds(6)),
          lastMismatchScan_(startedAt_ - std::chrono::seconds(11)) {
        struct utsname uts{};
        if (::uname(&uts) == 0) {
            hostname_ = uts.nodename;
            kernel_ = std::string(uts.sysname) + " " + uts.release + " " + uts.machine;
        }
        osName_ = detectOsName();
        userName_ = detectUserName();
        privileged_ = (::geteuid() == 0);
    }

    int run() {
        setupCurses();
        addEvent(Severity::Info, "startup", "Rescue 0.1 started in read-only monitoring mode");
        addEvent(Severity::Info, "calibration", "Learning normal system state for " +
                 std::to_string(options_.calibrationSeconds) + " seconds");
        addEvent(privileged_ ? Severity::Info : Severity::Low, "visibility",
                 privileged_ ? "Running as root: enhanced process and file visibility"
                             : "Running unprivileged: some process paths and protected files are not visible");
        addEvent(watcher_.available() ? Severity::Info : Severity::Low, "filesystem",
                 watcher_.available() ? "Live filesystem watchers active on " + std::to_string(watcher_.watchCount()) + " directories"
                                      : "inotify unavailable; live filesystem events are disabled");

        bool quit = false;
        while (!quit && !g_stop.load()) {
            const auto now = Clock::now();
            const bool wasCalibrating = calibrating_;
            calibrating_ = now < calibrationEnds_;

            if (wasCalibrating && !calibrating_) finishCalibration();

            pollFilesystemEvents();
            performScans(now);
            draw();
            const int ch = getch();
            switch (ch) {
                case 'q': case 'Q': quit = true; break;
                case 'r': case 'R': saveReport(); break;
                case 'p': case 'P':
                    paused_ = !paused_;
                    pausedEventCount_ = paused_ ? events_.size() : 0;
                    break;
                case 'c': case 'C':
                    events_.clear();
                    addEvent(Severity::Info, "ui", "Event history cleared by operator");
                    break;
                case 'h': case 'H': showHelp_ = !showHelp_; break;
                default: break;
            }
        }

        endwin();
        std::cout << "Rescue stopped.\n";
        if (!lastReportPath_.empty()) std::cout << "Last report: " << lastReportPath_ << '\n';
        return 0;
    }

private:
    static std::string detectOsName() {
        std::ifstream in("/etc/os-release");
        std::string line;
        while (std::getline(in, line)) {
            if (line.rfind("PRETTY_NAME=", 0) == 0) {
                std::string value = line.substr(12);
                if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
                    value = value.substr(1, value.size() - 2);
                return value;
            }
        }
        return "Linux";
    }

    static std::string detectUserName() {
        if (const passwd* pw = ::getpwuid(::geteuid())) return pw->pw_name;
        return std::to_string(::geteuid());
    }

    void setupCurses() {
        initscr();
        cbreak();
        noecho();
        keypad(stdscr, TRUE);
        // Wait up to one refresh interval for keyboard input. This is more reliable
        // than sampling a nonblocking getch() and sleeping afterward.
        timeout(options_.refreshMs);
        curs_set(0);
        if (options_.color && has_colors()) {
            start_color();
            use_default_colors();
            init_pair(1, COLOR_WHITE, -1);
            init_pair(2, COLOR_GREEN, -1);
            init_pair(3, COLOR_YELLOW, -1);
            init_pair(4, COLOR_RED, -1);
            init_pair(5, COLOR_CYAN, -1);
            init_pair(6, COLOR_BLUE, -1);
            init_pair(7, COLOR_MAGENTA, -1);
        }
    }

    void addEvent(Severity severity, const std::string& category, const std::string& message) {
        events_.push_back({std::time(nullptr), severity, category, message});
        constexpr std::size_t maxEvents = 50000;
        if (events_.size() > maxEvents) events_.erase(events_.begin(), events_.begin() + 1000);
    }

    void setFinding(const std::string& key, Severity severity, const std::string& category,
                    const std::string& message, bool active) {
        const std::time_t now = std::time(nullptr);
        auto it = findings_.find(key);
        if (active) {
            if (it == findings_.end() || !it->second.active) {
                findings_[key] = {severity, category, message, now, now, true};
                addEvent(severity, category, message);
            } else {
                it->second.lastSeen = now;
                it->second.message = message;
                it->second.severity = severity;
            }
        } else if (it != findings_.end() && it->second.active) {
            it->second.active = false;
            it->second.lastSeen = now;
            addEvent(Severity::Info, category, "Resolved: " + it->second.message);
        }
    }

    void performScans(Clock::time_point now) {
        if (now - lastProcessScan_ >= std::chrono::seconds(1)) {
            scanProcessState();
            lastProcessScan_ = now;
        }
        if (now - lastSocketScan_ >= std::chrono::seconds(2)) {
            scanSocketState();
            lastSocketScan_ = now;
        }
        if (now - lastIntegrityScan_ >= std::chrono::seconds(5)) {
            scanIntegrityState();
            lastIntegrityScan_ = now;
        }
        if (!calibrating_ && now - lastMismatchScan_ >= std::chrono::seconds(10)) {
            scanProcessViewMismatch();
            lastMismatchScan_ = now;
        }

        if (now - lastMetricsAt_ >= std::chrono::milliseconds(500)) {
            const double elapsed = std::chrono::duration<double>(now - lastMetricsAt_).count();
            metrics_ = readMetrics(processes_, sockets_, static_cast<int>(modules_.size()),
                                   static_cast<int>(mounts_.size()), elapsed,
                                   prevCpuTotal_, prevCpuIdle_, prevRx_, prevTx_);
            lastMetricsAt_ = now;
        }
    }

    void scanProcessState() {
        auto current = scanProcesses();

        if (calibrating_) {
            for (const auto& [_, p] : current) if (!p.exe.empty()) baseline_.processExecutables.insert(p.exe);
        } else if (!processes_.empty()) {
            int startsLogged = 0;
            int exitsLogged = 0;
            for (const auto& [pid, p] : current) {
                if (processes_.find(pid) == processes_.end()) {
                    if (startsLogged < 12) {
                        addEvent(Severity::Info, "process", "Started PID " + std::to_string(pid) + " " +
                                 (p.name.empty() ? "?" : p.name) + (p.exe.empty() ? "" : " -> " + p.exe));
                    }
                    ++startsLogged;
                }
            }
            if (startsLogged > 12) addEvent(Severity::Info, "process", std::to_string(startsLogged - 12) + " additional processes started");

            for (const auto& [pid, p] : processes_) {
                if (current.find(pid) == current.end()) {
                    if (exitsLogged < 8) addEvent(Severity::Info, "process", "Exited PID " + std::to_string(pid) + " " + p.name);
                    ++exitsLogged;
                }
            }
            if (exitsLogged > 8) addEvent(Severity::Info, "process", std::to_string(exitsLogged - 8) + " additional processes exited");
        }

        std::set<std::string> activeProcessFindings;
        if (!calibrating_) {
            for (const auto& [pid, p] : current) {
                if (isSuspiciousExecutablePath(p.exe)) {
                    const std::string key = "proc-path:" + std::to_string(pid);
                    activeProcessFindings.insert(key);
                    const Severity sev = p.exe.find(" (deleted)") != std::string::npos ? Severity::High : Severity::Medium;
                    setFinding(key, sev, "process", "Suspicious executable path for PID " + std::to_string(pid) +
                               " (" + p.name + "): " + p.exe, true);
                }
                if (p.tracerPid > 0 && (p.uid == 0 || pid == 1)) {
                    const std::string key = "traced:" + std::to_string(pid);
                    activeProcessFindings.insert(key);
                    setFinding(key, Severity::Medium, "process", "Privileged process PID " + std::to_string(pid) +
                               " (" + p.name + ") is being traced by PID " + std::to_string(p.tracerPid), true);
                }
            }
            for (auto& [key, finding] : findings_) {
                if (finding.active && (key.rfind("proc-path:", 0) == 0 || key.rfind("traced:", 0) == 0) &&
                    activeProcessFindings.find(key) == activeProcessFindings.end()) {
                    setFinding(key, finding.severity, finding.category, finding.message, false);
                }
            }
        }

        processes_ = std::move(current);
    }

    void scanSocketState() {
        SocketSnapshot current = scanSockets();
        if (calibrating_) {
            baseline_.listeners.insert(current.listeners.begin(), current.listeners.end());
            baseline_.remotes.insert(current.remotes.begin(), current.remotes.end());
        } else {
            std::set<std::string> active;
            for (const auto& listener : current.listeners) {
                if (baseline_.listeners.find(listener) == baseline_.listeners.end()) {
                    const std::string key = "listener:" + listener;
                    active.insert(key);
                    setFinding(key, Severity::Medium, "network", "New listening socket after calibration: " + listener, true);
                }
            }
            for (auto& [key, finding] : findings_) {
                if (finding.active && key.rfind("listener:", 0) == 0 && active.find(key) == active.end())
                    setFinding(key, finding.severity, finding.category, finding.message, false);
            }

            int newRemoteCount = 0;
            for (const auto& remote : current.remotes) {
                if (sockets_.remotes.find(remote) == sockets_.remotes.end()) ++newRemoteCount;
            }
            if (newRemoteCount > 0 && newRemoteCount <= 10)
                addEvent(Severity::Info, "network", std::to_string(newRemoteCount) + " new established network endpoint(s)");
            else if (newRemoteCount > 10)
                addEvent(Severity::Low, "network", "Burst of " + std::to_string(newRemoteCount) + " new established network endpoints");
        }
        sockets_ = std::move(current);
    }

    void scanIntegrityState() {
        auto currentModules = scanModules();
        auto currentMounts = scanMounts();
        auto currentHashes = scanCriticalFiles();
        auto currentSysctls = scanSysctls();
        const int currentTaint = readKernelTaint();

        if (calibrating_) {
            baseline_.modules.insert(currentModules.begin(), currentModules.end());
            baseline_.mounts.insert(currentMounts.begin(), currentMounts.end());
            baseline_.criticalHashes = currentHashes;
            baseline_.sysctls = currentSysctls;
            baseline_.kernelTaint = currentTaint;
        } else {
            std::set<std::string> activeModules;
            for (const auto& module : currentModules) {
                if (baseline_.modules.find(module) == baseline_.modules.end()) {
                    const std::string key = "module:" + module;
                    activeModules.insert(key);
                    setFinding(key, Severity::Medium, "kernel", "Kernel module loaded after calibration: " + module, true);
                }
            }
            closeMissingFindings("module:", activeModules);

            std::set<std::string> activeMounts;
            for (const auto& mount : currentMounts) {
                if (baseline_.mounts.find(mount) == baseline_.mounts.end()) {
                    const std::string key = "mount:" + mount;
                    activeMounts.insert(key);
                    setFinding(key, Severity::Low, "mount", "New mount after calibration: " + mount, true);
                }
            }
            closeMissingFindings("mount:", activeMounts);

            std::set<std::string> activeFiles;
            for (const auto& [path, fingerprint] : currentHashes) {
                auto base = baseline_.criticalHashes.find(path);
                if (base != baseline_.criticalHashes.end() && base->second != fingerprint) {
                    const std::string key = "file:" + path;
                    activeFiles.insert(key);
                    Severity sev = (path == "/etc/ld.so.preload" || path == "/etc/passwd" || path == "/etc/shadow" || path == "/usr/bin/sudo")
                        ? Severity::High : Severity::Medium;
                    setFinding(key, sev, "integrity", "Critical file changed since calibration: " + path, true);
                }
            }
            closeMissingFindings("file:", activeFiles);

            std::set<std::string> activeSysctls;
            for (const auto& [name, value] : currentSysctls) {
                auto base = baseline_.sysctls.find(name);
                if (base != baseline_.sysctls.end() && base->second != value) {
                    const std::string key = "sysctl:" + name;
                    activeSysctls.insert(key);
                    setFinding(key, Severity::Medium, "kernel", "Security-related sysctl changed: " + name +
                               " (" + base->second + " -> " + value + ")", true);
                }
            }
            closeMissingFindings("sysctl:", activeSysctls);

            const bool taintChanged = baseline_.kernelTaint >= 0 && currentTaint >= 0 && currentTaint != baseline_.kernelTaint;
            setFinding("kernel-taint", Severity::Medium, "kernel",
                       "Kernel taint value changed from " + std::to_string(baseline_.kernelTaint) +
                       " to " + std::to_string(currentTaint), taintChanged);
        }

        modules_ = std::move(currentModules);
        mounts_ = std::move(currentMounts);
        criticalHashes_ = std::move(currentHashes);
        sysctls_ = std::move(currentSysctls);
    }

    void closeMissingFindings(const std::string& prefix, const std::set<std::string>& active) {
        for (auto& [key, finding] : findings_) {
            if (finding.active && key.rfind(prefix, 0) == 0 && active.find(key) == active.end())
                setFinding(key, finding.severity, finding.category, finding.message, false);
        }
    }

    void scanProcessViewMismatch() {
        const std::set<int> proc = procPidSet(processes_);
        const std::set<int> ps = psPidSet();
        if (ps.empty()) {
            setFinding("proc-view", Severity::Low, "heuristic", "Could not query secondary process view using ps", true);
            return;
        }
        std::set<int> procOnly;
        std::set<int> psOnly;
        std::set_difference(proc.begin(), proc.end(), ps.begin(), ps.end(), std::inserter(procOnly, procOnly.end()));
        std::set_difference(ps.begin(), ps.end(), proc.begin(), proc.end(), std::inserter(psOnly, psOnly.end()));

        std::set<int> persistentProcOnly;
        std::set<int> persistentPsOnly;
        std::set_intersection(procOnly.begin(), procOnly.end(), lastProcOnly_.begin(), lastProcOnly_.end(),
                              std::inserter(persistentProcOnly, persistentProcOnly.end()));
        std::set_intersection(psOnly.begin(), psOnly.end(), lastPsOnly_.begin(), lastPsOnly_.end(),
                              std::inserter(persistentPsOnly, persistentPsOnly.end()));

        const bool persistent = !persistentProcOnly.empty() || !persistentPsOnly.empty();
        std::string message = "Persistent process-view mismatch";
        if (!persistentProcOnly.empty()) message += "; /proc-only PIDs=" + setDifferenceSummary(persistentProcOnly, {});
        if (!persistentPsOnly.empty()) message += "; ps-only PIDs=" + setDifferenceSummary(persistentPsOnly, {});
        setFinding("proc-view", Severity::High, "heuristic", message, persistent);
        lastProcOnly_ = std::move(procOnly);
        lastPsOnly_ = std::move(psOnly);
    }

    void pollFilesystemEvents() {
        for (const auto& change : watcher_.poll()) {
            if (calibrating_) continue;
            std::string action = "changed";
            if (change.mask & (IN_CREATE | IN_MOVED_TO)) action = "created";
            else if (change.mask & (IN_DELETE | IN_MOVED_FROM)) action = "removed";
            else if (change.mask & IN_CLOSE_WRITE) action = "written";
            else if (change.mask & IN_ATTRIB) action = "metadata changed";

            Severity sev = Severity::Info;
            if (change.path.rfind("/etc/", 0) == 0) sev = Severity::Low;
            if (change.path.rfind("/tmp/", 0) == 0 || change.path.rfind("/var/tmp/", 0) == 0 ||
                change.path.rfind("/dev/shm/", 0) == 0) {
                struct stat st{};
                if (::stat(change.path.c_str(), &st) == 0 && (st.st_mode & 0111)) sev = Severity::Medium;
            }
            addEvent(sev, "filesystem", change.path + " " + action);
        }
    }

    void finishCalibration() {
        // Capture final baseline state in case a scanner did not run at the exact boundary.
        baseline_.listeners.insert(sockets_.listeners.begin(), sockets_.listeners.end());
        baseline_.remotes.insert(sockets_.remotes.begin(), sockets_.remotes.end());
        baseline_.modules.insert(modules_.begin(), modules_.end());
        baseline_.mounts.insert(mounts_.begin(), mounts_.end());
        baseline_.criticalHashes = criticalHashes_;
        baseline_.sysctls = sysctls_;
        baseline_.kernelTaint = readKernelTaint();
        addEvent(Severity::Info, "calibration", "Calibration complete. Baseline locked; anomaly detection is active");
    }

    int integrityScore() const {
        int score = 100;
        for (const auto& [_, f] : findings_) {
            if (!f.active) continue;
            switch (f.severity) {
                case Severity::High: score -= 25; break;
                case Severity::Medium: score -= 10; break;
                case Severity::Low: score -= 3; break;
                case Severity::Info: break;
            }
        }
        return std::max(0, score);
    }

    int activeFindingCount() const {
        return static_cast<int>(std::count_if(findings_.begin(), findings_.end(),
            [](const auto& item) { return item.second.active; }));
    }

    void drawBox(int y, int x, int h, int w, const std::string& title, int color = 5) {
        if (h < 2 || w < 4) return;
        attron(COLOR_PAIR(color));
        mvhline(y, x + 1, ACS_HLINE, w - 2);
        mvhline(y + h - 1, x + 1, ACS_HLINE, w - 2);
        mvvline(y + 1, x, ACS_VLINE, h - 2);
        mvvline(y + 1, x + w - 1, ACS_VLINE, h - 2);
        mvaddch(y, x, ACS_ULCORNER);
        mvaddch(y, x + w - 1, ACS_URCORNER);
        mvaddch(y + h - 1, x, ACS_LLCORNER);
        mvaddch(y + h - 1, x + w - 1, ACS_LRCORNER);
        if (!title.empty() && w > static_cast<int>(title.size()) + 4) {
            mvprintw(y, x + 2, " %s ", title.c_str());
        }
        attroff(COLOR_PAIR(color));
    }

    void drawBar(int y, int x, int width, double percent, int color) {
        percent = std::clamp(percent, 0.0, 100.0);
        const int filled = static_cast<int>(std::round((percent / 100.0) * width));
        attron(COLOR_PAIR(color));
        for (int i = 0; i < width; ++i) mvaddch(y, x + i, i < filled ? ACS_CKBOARD : ACS_BULLET);
        attroff(COLOR_PAIR(color));
    }

    std::string truncate(const std::string& s, int width) const {
        if (width <= 0) return "";
        if (static_cast<int>(s.size()) <= width) return s;
        if (width <= 3) return s.substr(0, static_cast<std::size_t>(width));
        return s.substr(0, static_cast<std::size_t>(width - 3)) + "...";
    }

    void draw() {
        erase();
        int rows = 0, cols = 0;
        getmaxyx(stdscr, rows, cols);
        if (rows < 24 || cols < 80) {
            attron(COLOR_PAIR(4) | A_BOLD);
            mvprintw(1, 2, "Rescue needs a terminal of at least 80x24. Current: %dx%d", cols, rows);
            attroff(COLOR_PAIR(4) | A_BOLD);
            mvprintw(3, 2, "Resize the terminal, or press q to quit.");
            refresh();
            return;
        }

        attron(COLOR_PAIR(5) | A_BOLD);
        mvprintw(0, 2, "RESCUE 0.1");
        attroff(COLOR_PAIR(5) | A_BOLD);
        mvprintw(0, 15, "Heuristic System Integrity Monitor");
        const std::string clock = timeString(std::time(nullptr), "%Y-%m-%d %H:%M:%S");
        mvprintw(0, std::max(2, cols - static_cast<int>(clock.size()) - 2), "%s", clock.c_str());

        const int score = integrityScore();
        int scoreColor = score >= 90 ? 2 : (score >= 65 ? 3 : 4);
        attron(COLOR_PAIR(scoreColor) | A_BOLD);
        mvprintw(1, 2, "Integrity score: %3d/100", score);
        attroff(COLOR_PAIR(scoreColor) | A_BOLD);
        mvprintw(1, 30, "Active findings: %d", activeFindingCount());
        mvprintw(1, std::max(52, cols - 46), "R report  p pause  c clear  h help  q quit");

        if (calibrating_) {
            const double elapsed = std::chrono::duration<double>(Clock::now() - startedAt_).count();
            const double pct = 100.0 * elapsed / static_cast<double>(options_.calibrationSeconds);
            attron(COLOR_PAIR(3) | A_BOLD);
            mvprintw(2, 2, "CALIBRATING");
            attroff(COLOR_PAIR(3) | A_BOLD);
            drawBar(2, 15, std::min(40, cols - 42), pct, 3);
            mvprintw(2, std::min(cols - 24, 58), "%3.0f%%  Do not interact with the system", std::min(100.0, pct));
        } else {
            attron(COLOR_PAIR(2) | A_BOLD);
            mvprintw(2, 2, "MONITORING ACTIVE");
            attroff(COLOR_PAIR(2) | A_BOLD);
            mvprintw(2, 23, "%s%s", privileged_ ? "enhanced visibility" : "standard visibility",
                     paused_ ? " | EVENT VIEW PAUSED" : "");
        }

        const int topY = 4;
        const int panelH = 12;
        const int leftW = cols / 2;
        drawBox(topY, 0, panelH, leftW, "LIVE TELEMETRY", 5);
        drawBox(topY, leftW, panelH, cols - leftW, "ACTIVE HEURISTIC FINDINGS", 7);

        const int barWidth = std::max(10, leftW - 30);
        mvprintw(topY + 2, 2, "CPU     %5.1f%%", metrics_.cpuPercent);
        drawBar(topY + 2, 16, barWidth, metrics_.cpuPercent, metrics_.cpuPercent > 90 ? 4 : (metrics_.cpuPercent > 70 ? 3 : 2));
        mvprintw(topY + 3, 2, "Memory  %5.1f%%", metrics_.memoryPercent);
        drawBar(topY + 3, 16, barWidth, metrics_.memoryPercent, metrics_.memoryPercent > 90 ? 4 : (metrics_.memoryPercent > 75 ? 3 : 2));
        mvprintw(topY + 4, 2, "Disk /  %5.1f%%", metrics_.diskPercent);
        drawBar(topY + 4, 16, barWidth, metrics_.diskPercent, metrics_.diskPercent > 95 ? 4 : (metrics_.diskPercent > 80 ? 3 : 2));
        mvprintw(topY + 6, 2, "Load: %.2f / %.2f / %.2f", metrics_.load1, metrics_.load5, metrics_.load15);
        mvprintw(topY + 7, 2, "Network: IN %-12s OUT %-12s", humanBytes(metrics_.netInBytesPerSec).c_str(), humanBytes(metrics_.netOutBytesPerSec).c_str());
        mvprintw(topY + 8, 2, "Processes: %d (%d root)   Uptime: %s", metrics_.processCount,
                 metrics_.rootProcessCount, humanDuration(metrics_.uptimeSeconds).c_str());
        mvprintw(topY + 9, 2, "Sockets: %d listening / %d established", metrics_.listenerCount, metrics_.establishedCount);
        mvprintw(topY + 10, 2, "Kernel modules: %d   Mounts: %d   Taint: %d", metrics_.moduleCount, metrics_.mountCount, metrics_.kernelTaint);

        int fy = topY + 2;
        const int findingWidth = cols - leftW - 4;
        std::vector<std::pair<std::string, Finding>> active;
        for (const auto& item : findings_) if (item.second.active) active.push_back(item);
        std::sort(active.begin(), active.end(), [](const auto& a, const auto& b) {
            if (a.second.severity != b.second.severity) return static_cast<int>(a.second.severity) > static_cast<int>(b.second.severity);
            return a.second.firstSeen > b.second.firstSeen;
        });
        if (active.empty()) {
            attron(COLOR_PAIR(2));
            mvprintw(fy, leftW + 2, "No active heuristic findings.");
            mvprintw(fy + 1, leftW + 2, "This is encouraging, but not proof of a clean kernel.");
            attroff(COLOR_PAIR(2));
        } else {
            for (const auto& [_, f] : active) {
                if (fy >= topY + panelH - 1) break;
                attron(COLOR_PAIR(severityColor(f.severity)) | A_BOLD);
                mvprintw(fy, leftW + 2, "%-6s", severityName(f.severity));
                attroff(COLOR_PAIR(severityColor(f.severity)) | A_BOLD);
                mvprintw(fy, leftW + 10, "%s", truncate(f.message, findingWidth - 8).c_str());
                ++fy;
            }
            if (static_cast<int>(active.size()) > panelH - 3)
                mvprintw(topY + panelH - 2, leftW + 2, "+ %d more findings", static_cast<int>(active.size()) - (panelH - 3));
        }

        const int eventsY = topY + panelH;
        const int eventsH = rows - eventsY;
        drawBox(eventsY, 0, eventsH, cols, "REAL-TIME SYSTEM EVENTS", 5);
        if (showHelp_) {
            drawHelp(eventsY + 1, eventsH - 2, cols - 2);
        } else {
            drawEvents(eventsY + 1, eventsH - 2, cols - 2);
        }

        refresh();
    }

    void drawEvents(int y, int h, int width) {
        if (h <= 0) return;
        if (events_.empty()) {
            mvprintw(y, 2, "No events recorded yet.");
            return;
        }
        const int rowsToShow = h;
        const std::size_t visibleCount = paused_ ? std::min(pausedEventCount_, events_.size()) : events_.size();
        int row = 0;
        auto it = events_.begin() + static_cast<std::ptrdiff_t>(visibleCount);
        while (it != events_.begin() && row < rowsToShow) {
            --it;
            const Event& e = *it;
            attron(COLOR_PAIR(severityColor(e.severity)) | (e.severity == Severity::High ? A_BOLD : A_NORMAL));
            mvprintw(y + row, 2, "%s %-6s", timeString(e.timestamp).c_str(), severityName(e.severity));
            attroff(COLOR_PAIR(severityColor(e.severity)) | (e.severity == Severity::High ? A_BOLD : A_NORMAL));
            const std::string text = "[" + e.category + "] " + e.message;
            mvprintw(y + row, 17, "%s", truncate(text, width - 17).c_str());
            ++row;
        }
    }

    void drawHelp(int y, int h, int width) {
        const std::vector<std::string> lines = {
            "R  Save a complete HTML report in the configured report directory",
            "p  Pause/resume only the event list display (monitoring continues)",
            "c  Clear the in-memory event history",
            "h  Toggle this help panel",
            "q  Quit Rescue cleanly",
            "",
            "Rescue 0.1 is a read-only heuristic monitor. It detects observable changes,",
            "not invisible kernel compromise. Confirm serious findings with trusted offline tools."
        };
        for (int i = 0; i < h && i < static_cast<int>(lines.size()); ++i)
            mvprintw(y + i, 2, "%s", truncate(lines[static_cast<std::size_t>(i)], width - 2).c_str());
    }

    std::string saveReport() {
        const std::string path = options_.reportDirectory + "/rescue-report-" + nowFileStamp() + ".html";
        addEvent(Severity::Info, "report", "Operator requested HTML report: " + path);
        std::ofstream out(path);
        if (!out) {
            addEvent(Severity::High, "report", "Could not write report: " + path + " (" + std::strerror(errno) + ")");
            return "";
        }

        const auto runtimeSeconds = std::chrono::duration_cast<std::chrono::seconds>(Clock::now() - startedAt_).count();
        out << "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            << "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            << "<title>Rescue 0.1 Report</title><style>"
            << ":root{color-scheme:dark}body{margin:0;background:#08111f;color:#dbeafe;font:15px/1.5 system-ui,sans-serif}"
            << ".wrap{max-width:1400px;margin:auto;padding:28px}.hero{background:linear-gradient(135deg,#0f2742,#101827);border:1px solid #24527d;border-radius:18px;padding:24px}"
            << "h1,h2{margin:.2em 0}h1{color:#67e8f9}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin:18px 0}"
            << ".card{background:#0d1b2a;border:1px solid #20364d;border-radius:12px;padding:14px}.big{font-size:28px;font-weight:800}"
            << ".ok{color:#86efac}.low{color:#93c5fd}.medium{color:#fde047}.high{color:#f87171}"
            << "table{width:100%;border-collapse:collapse;background:#0b1726;border-radius:12px;overflow:hidden}th,td{text-align:left;padding:9px;border-bottom:1px solid #20364d;vertical-align:top}th{background:#12263d;position:sticky;top:0}"
            << "code{white-space:pre-wrap;word-break:break-all}.note{color:#94a3b8}.section{margin-top:28px}.pill{display:inline-block;border-radius:999px;padding:3px 9px;background:#19314b;margin-right:6px}"
            << "</style></head><body><div class=\"wrap\">"
            << "<div class=\"hero\"><h1>Rescue 0.1 — System Integrity Report</h1>"
            << "<p>Generated " << htmlEscape(timeString(std::time(nullptr), "%Y-%m-%d %H:%M:%S %Z")) << " on " << htmlEscape(hostname_) << ".</p>"
            << "<p class=\"note\">Read-only heuristic observations. A clean report is not cryptographic proof that the kernel or firmware is uncompromised.</p></div>";

        const int score = integrityScore();
        const std::string scoreClass = score >= 90 ? "ok" : (score >= 65 ? "medium" : "high");
        out << "<div class=\"grid\">"
            << "<div class=\"card\"><div>Integrity score</div><div class=\"big " << scoreClass << "\">" << score << "/100</div></div>"
            << "<div class=\"card\"><div>Active findings</div><div class=\"big\">" << activeFindingCount() << "</div></div>"
            << "<div class=\"card\"><div>Monitoring duration</div><div class=\"big\">" << htmlEscape(humanDuration(runtimeSeconds)) << "</div></div>"
            << "<div class=\"card\"><div>Visibility</div><div class=\"big\">" << (privileged_ ? "Root" : "User") << "</div></div>"
            << "</div>";

        out << "<div class=\"section\"><h2>System summary</h2><table><tbody>"
            << row("Host", hostname_) << row("Operating system", osName_) << row("Kernel", kernel_)
            << row("Monitor user", userName_) << row("Calibration", std::to_string(options_.calibrationSeconds) + " seconds")
            << row("CPU", percent(metrics_.cpuPercent)) << row("Memory", percent(metrics_.memoryPercent))
            << row("Root filesystem", percent(metrics_.diskPercent)) << row("Load averages", loads())
            << row("Network", "IN " + humanBytes(metrics_.netInBytesPerSec) + " / OUT " + humanBytes(metrics_.netOutBytesPerSec))
            << row("Processes", std::to_string(metrics_.processCount) + " total; " + std::to_string(metrics_.rootProcessCount) + " root")
            << row("Sockets", std::to_string(metrics_.listenerCount) + " listening; " + std::to_string(metrics_.establishedCount) + " established")
            << row("Kernel state", std::to_string(metrics_.moduleCount) + " modules; taint=" + std::to_string(metrics_.kernelTaint))
            << "</tbody></table></div>";

        out << "<div class=\"section\"><h2>Active findings</h2>";
        bool any = false;
        out << "<table><thead><tr><th>Severity</th><th>Category</th><th>First seen</th><th>Finding</th></tr></thead><tbody>";
        for (const auto& [_, f] : findings_) {
            if (!f.active) continue;
            any = true;
            out << "<tr><td class=\"" << severityCss(f.severity) << "\">" << severityName(f.severity)
                << "</td><td>" << htmlEscape(f.category) << "</td><td>" << htmlEscape(timeString(f.firstSeen, "%Y-%m-%d %H:%M:%S"))
                << "</td><td>" << htmlEscape(f.message) << "</td></tr>";
        }
        if (!any) out << "<tr><td colspan=\"4\" class=\"ok\">No active heuristic findings at report time.</td></tr>";
        out << "</tbody></table></div>";

        out << "<div class=\"section\"><h2>Baseline and current inventory</h2><div class=\"grid\">"
            << inventoryCard("Listening sockets", baseline_.listeners.size(), sockets_.listeners.size())
            << inventoryCard("Kernel modules", baseline_.modules.size(), modules_.size())
            << inventoryCard("Mounts", baseline_.mounts.size(), mounts_.size())
            << inventoryCard("Known executable paths", baseline_.processExecutables.size(), processExecutableCount())
            << "</div></div>";

        out << "<div class=\"section\"><h2>Security-related sysctls</h2><table><thead><tr><th>Name</th><th>Baseline</th><th>Current</th></tr></thead><tbody>";
        for (const auto& [name, base] : baseline_.sysctls) {
            const auto it = sysctls_.find(name);
            out << "<tr><td><code>" << htmlEscape(name) << "</code></td><td>" << htmlEscape(base)
                << "</td><td>" << htmlEscape(it == sysctls_.end() ? "unavailable" : it->second) << "</td></tr>";
        }
        out << "</tbody></table></div>";

        out << "<div class=\"section\"><h2>Critical file fingerprints</h2><table><thead><tr><th>Path</th><th>Baseline</th><th>Current</th></tr></thead><tbody>";
        for (const auto& [pathName, base] : baseline_.criticalHashes) {
            const auto it = criticalHashes_.find(pathName);
            out << "<tr><td><code>" << htmlEscape(pathName) << "</code></td><td><code>" << htmlEscape(base)
                << "</code></td><td><code>" << htmlEscape(it == criticalHashes_.end() ? "unavailable" : it->second) << "</code></td></tr>";
        }
        out << "</tbody></table></div>";

        out << "<div class=\"section\"><h2>Event timeline (" << events_.size() << ")</h2><table><thead><tr><th>Time</th><th>Severity</th><th>Category</th><th>Event</th></tr></thead><tbody>";
        for (const auto& e : events_) {
            out << "<tr><td>" << htmlEscape(timeString(e.timestamp, "%Y-%m-%d %H:%M:%S")) << "</td><td class=\"" << severityCss(e.severity) << "\">"
                << severityName(e.severity) << "</td><td>" << htmlEscape(e.category) << "</td><td>" << htmlEscape(e.message) << "</td></tr>";
        }
        out << "</tbody></table></div>";

        out << "<div class=\"section note\"><p>Recommended follow-up for high-severity findings: preserve evidence, avoid rebooting unless containment requires it, disconnect unneeded networks, and validate from trusted offline media or a known-good host.</p></div>"
            << "</div></body></html>";
        out.close();
        lastReportPath_ = path;
        addEvent(Severity::Info, "report", "HTML report saved successfully: " + path);
        return path;
    }

    static std::string severityCss(Severity s) {
        switch (s) {
            case Severity::High: return "high";
            case Severity::Medium: return "medium";
            case Severity::Low: return "low";
            case Severity::Info: return "ok";
        }
        return "";
    }

    static std::string row(const std::string& key, const std::string& value) {
        return "<tr><th>" + htmlEscape(key) + "</th><td>" + htmlEscape(value) + "</td></tr>";
    }

    static std::string percent(double value) {
        std::ostringstream out;
        out << std::fixed << std::setprecision(1) << value << '%';
        return out.str();
    }

    std::string loads() const {
        std::ostringstream out;
        out << std::fixed << std::setprecision(2) << metrics_.load1 << " / " << metrics_.load5 << " / " << metrics_.load15;
        return out.str();
    }

    static std::string inventoryCard(const std::string& name, std::size_t baseline, std::size_t current) {
        std::ostringstream out;
        out << "<div class=\"card\"><strong>" << htmlEscape(name) << "</strong><p>Baseline: " << baseline
            << "<br>Current: " << current << "</p></div>";
        return out.str();
    }

    std::size_t processExecutableCount() const {
        std::set<std::string> paths;
        for (const auto& [_, p] : processes_) if (!p.exe.empty()) paths.insert(p.exe);
        return paths.size();
    }

    Options options_;
    Clock::time_point startedAt_;
    Clock::time_point calibrationEnds_;
    Clock::time_point lastMetricsAt_;
    Clock::time_point lastProcessScan_;
    Clock::time_point lastSocketScan_;
    Clock::time_point lastIntegrityScan_;
    Clock::time_point lastMismatchScan_;

    bool calibrating_{true};
    bool paused_{false};
    bool showHelp_{false};
    std::size_t pausedEventCount_{0};
    bool privileged_{false};

    std::string hostname_{"unknown"};
    std::string kernel_{"unknown"};
    std::string osName_{"Linux"};
    std::string userName_{"unknown"};
    std::string lastReportPath_;

    std::vector<Event> events_;
    std::map<std::string, Finding> findings_;
    Baseline baseline_;
    Metrics metrics_;
    std::map<int, ProcessInfo> processes_;
    SocketSnapshot sockets_;
    std::set<std::string> modules_;
    std::set<std::string> mounts_;
    std::map<std::string, std::string> criticalHashes_;
    std::map<std::string, std::string> sysctls_;
    std::set<int> lastProcOnly_;
    std::set<int> lastPsOnly_;
    InotifyWatcher watcher_;

    unsigned long long prevCpuTotal_{0};
    unsigned long long prevCpuIdle_{0};
    unsigned long long prevRx_{0};
    unsigned long long prevTx_{0};
};

void printHelp(const char* argv0) {
    std::cout
        << "Rescue 0.1 - heuristic Linux system integrity monitor\n\n"
        << "Usage: " << argv0 << " [options]\n\n"
        << "Options:\n"
        << "  --calibration SECONDS  Baseline learning time (default: 30)\n"
        << "  --refresh MS           UI refresh delay in milliseconds (default: 250)\n"
        << "  --report-dir PATH      Directory for HTML reports (default: current directory)\n"
        << "  --no-color             Disable terminal colors\n"
        << "  -h, --help             Show this help\n\n"
        << "Runtime keys: R report, p pause view, c clear events, h help, q quit\n";
}

std::optional<Options> parseOptions(int argc, char** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        auto requireValue = [&](const std::string& name) -> std::optional<std::string> {
            if (i + 1 >= argc) {
                std::cerr << name << " requires a value\n";
                return std::nullopt;
            }
            return std::string(argv[++i]);
        };
        if (arg == "-h" || arg == "--help") {
            printHelp(argv[0]);
            return std::nullopt;
        } else if (arg == "--calibration") {
            auto value = requireValue(arg);
            if (!value) return std::nullopt;
            try { options.calibrationSeconds = std::stoi(*value); } catch (...) { options.calibrationSeconds = -1; }
            if (options.calibrationSeconds < 1 || options.calibrationSeconds > 3600) {
                std::cerr << "Calibration must be between 1 and 3600 seconds\n";
                return std::nullopt;
            }
        } else if (arg == "--refresh") {
            auto value = requireValue(arg);
            if (!value) return std::nullopt;
            try { options.refreshMs = std::stoi(*value); } catch (...) { options.refreshMs = -1; }
            if (options.refreshMs < 50 || options.refreshMs > 5000) {
                std::cerr << "Refresh must be between 50 and 5000 ms\n";
                return std::nullopt;
            }
        } else if (arg == "--report-dir") {
            auto value = requireValue(arg);
            if (!value) return std::nullopt;
            options.reportDirectory = *value;
        } else if (arg == "--no-color") {
            options.color = false;
        } else {
            std::cerr << "Unknown option: " << arg << '\n';
            printHelp(argv[0]);
            return std::nullopt;
        }
    }

    struct stat st{};
    if (::stat(options.reportDirectory.c_str(), &st) != 0 || !S_ISDIR(st.st_mode)) {
        std::cerr << "Report directory does not exist or is not a directory: " << options.reportDirectory << '\n';
        return std::nullopt;
    }
    return options;
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);
    auto options = parseOptions(argc, argv);
    if (!options) {
        for (int i = 1; i < argc; ++i) {
            if (std::string(argv[i]) == "-h" || std::string(argv[i]) == "--help") return 0;
        }
        return argc > 1 ? 1 : 0;
    }
    RescueApp app(*options);
    return app.run();
}
