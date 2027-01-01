#include "rescue/collectors.hpp"

#include "rescue/util.hpp"

#include <arpa/inet.h>

#include <array>
#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <dirent.h>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace rescue {

std::string decodeIpv4(const std::string& hex) {
    if (hex.size() != 8) return hex;
    unsigned int value = 0;
    std::istringstream input(hex);
    input >> std::hex >> value;
    std::ostringstream output;
    output << (value & 0xffU) << '.' << ((value >> 8U) & 0xffU) << '.'
           << ((value >> 16U) & 0xffU) << '.' << ((value >> 24U) & 0xffU);
    return output.str();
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
    std::istringstream portInput(portHex);
    portInput >> std::hex >> port;
    const std::string ip = ipv6 ? decodeIpv6(ipHex) : decodeIpv4(ipHex);
    return (ipv6 ? "[" + ip + "]" : ip) + ":" + std::to_string(port);
}

namespace {

std::string socketStateName(const std::string& state, bool datagram) {
    if (state == "01") return "ESTABLISHED";
    if (state == "02") return "SYN_SENT";
    if (state == "03") return "SYN_RECV";
    if (state == "04") return "FIN_WAIT1";
    if (state == "05") return "FIN_WAIT2";
    if (state == "06") return "TIME_WAIT";
    if (state == "07") return datagram ? "UNCONNECTED" : "CLOSE";
    if (state == "08") return "CLOSE_WAIT";
    if (state == "09") return "LAST_ACK";
    if (state == "0A") return "LISTEN";
    if (state == "0B") return "CLOSING";
    return "STATE_" + state;
}

bool parseUnsigned(const std::string& text, std::uint64_t& value) {
    if (text.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const unsigned long long parsed = std::strtoull(text.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') return false;
    value = static_cast<std::uint64_t>(parsed);
    return true;
}

SocketOwner ownerFromProcess(const ProcessInfo& process,
                             const std::map<int, ProcessInfo>& processes) {
    SocketOwner owner;
    owner.pid = process.pid;
    owner.startTimeTicks = process.startTimeTicks;
    owner.parentPid = process.parentPid;
    owner.uid = process.uid;
    owner.processName = process.name;
    owner.executable = process.exe;
    const auto parent = processes.find(process.parentPid);
    if (parent != processes.end()) {
        owner.parentName = parent->second.name;
        owner.parentExecutable = parent->second.exe;
    }
    owner.netNamespace = process.netNamespace;
    owner.cgroup = process.cgroup;
    return owner;
}

std::map<std::uint64_t, std::vector<SocketOwner>> scanSocketOwners(
    const std::map<int, ProcessInfo>& processes) {
    std::map<std::uint64_t, std::vector<SocketOwner>> result;
    std::set<std::pair<std::uint64_t, int>> seen;

    for (const auto& [pid, process] : processes) {
        if (process.startTimeTicks == 0U) continue;
        const ProcessInfo before = scanProcess(pid);
        if (before.pid != pid || before.startTimeTicks == 0U ||
            before.startTimeTicks != process.startTimeTicks) continue;

        const std::string fdDirectory = "/proc/" + std::to_string(pid) + "/fd";
        DIR* directory = ::opendir(fdDirectory.c_str());
        if (!directory) continue;
        std::vector<std::uint64_t> observedInodes;
        while (dirent* entry = ::readdir(directory)) {
            if (!std::isdigit(static_cast<unsigned char>(entry->d_name[0]))) continue;
            const std::string target = readLink(fdDirectory + "/" + entry->d_name);
            constexpr const char* prefix = "socket:[";
            if (target.rfind(prefix, 0) != 0 || target.size() < 10U || target.back() != ']') continue;
            std::uint64_t inode = 0;
            if (!parseUnsigned(target.substr(8U, target.size() - 9U), inode) || inode == 0U) continue;
            observedInodes.push_back(inode);
        }
        ::closedir(directory);

        const ProcessInfo after = scanProcess(pid);
        if (after.pid != pid || after.startTimeTicks == 0U ||
            after.startTimeTicks != before.startTimeTicks) continue;

        const SocketOwner owner = ownerFromProcess(before, processes);
        for (const std::uint64_t inode : observedInodes) {
            if (!seen.emplace(inode, pid).second) continue;
            result[inode].push_back(owner);
        }
    }
    return result;
}

void scanSocketFile(const std::string& path, const std::string& protocol, bool ipv6,
                    bool datagram, SocketSnapshot& snapshot) {
    std::ifstream input(path);
    parseSocketTable(input, protocol, ipv6, datagram, snapshot);
}

void attachOwners(SocketSnapshot& snapshot,
                  const std::map<std::uint64_t, std::vector<SocketOwner>>& owners) {
    snapshot.attributed = 0;
    snapshot.unattributed = 0;
    snapshot.multiOwner = 0;
    for (auto& record : snapshot.records) {
        const auto found = owners.find(record.inode);
        if (found == owners.end() || found->second.empty()) {
            ++snapshot.unattributed;
            continue;
        }
        record.owners = found->second;
        ++snapshot.attributed;
        if (record.owners.size() > 1U) ++snapshot.multiOwner;
    }
}

} // namespace

void parseSocketTable(std::istream& input, const std::string& protocol, bool ipv6,
                      bool datagram, SocketSnapshot& snapshot) {
    std::string line;
    std::getline(input, line); // header
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::vector<std::string> tokens;
        std::string token;
        while (fields >> token) tokens.push_back(token);
        if (tokens.size() < 10U) continue;

        const std::string& local = tokens[1];
        const std::string& remote = tokens[2];
        const std::string& stateCode = tokens[3];
        std::uint64_t uid = 0;
        std::uint64_t inode = 0;
        if (!parseUnsigned(tokens[7], uid) || !parseUnsigned(tokens[9], inode)) continue;

        NetworkSocket record;
        record.protocol = protocol;
        record.localEndpoint = endpointFromProc(local, ipv6);
        record.remoteEndpoint = endpointFromProc(remote, ipv6);
        record.state = socketStateName(stateCode, datagram);
        record.inode = inode;
        record.socketUid = uid <= static_cast<std::uint64_t>(INT32_MAX)
            ? static_cast<int>(uid) : -1;
        record.listening = stateCode == "0A" || (datagram && stateCode == "07");
        record.connected = stateCode == "01";

        if (record.listening) {
            snapshot.listeners.insert(protocol + " " + record.localEndpoint);
        } else if (record.connected) {
            ++snapshot.established;
            snapshot.remotes.insert(protocol + " " + record.localEndpoint + " -> " +
                                    record.remoteEndpoint);
        }
        if (record.listening || record.connected) {
            snapshot.records.push_back(std::move(record));
        }
    }
}

SocketSnapshot scanSockets(const std::map<int, ProcessInfo>& processes) {
    SocketSnapshot result;
    scanSocketFile("/proc/net/tcp", "tcp4", false, false, result);
    scanSocketFile("/proc/net/tcp6", "tcp6", true, false, result);
    scanSocketFile("/proc/net/udp", "udp4", false, true, result);
    scanSocketFile("/proc/net/udp6", "udp6", true, true, result);
    attachOwners(result, scanSocketOwners(processes));
    return result;
}

SocketSnapshot scanSockets() {
    return scanSockets(scanProcesses());
}

} // namespace rescue
