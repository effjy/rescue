#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <iosfwd>
#include <map>
#include <set>
#include <string>
#include <utility>

namespace rescue {

std::set<std::string> parseModules(std::istream& input);
std::set<std::string> parseMounts(std::istream& input);
void parseProcessStatus(std::istream& input, ProcessInfo& process);
bool parseProcessStat(std::istream& input, ProcessInfo& process);
void parseSocketTable(std::istream& input, const std::string& protocol, bool ipv6,
                      bool datagram, SocketSnapshot& snapshot);

std::set<std::string> scanModules();
std::set<std::string> scanMounts();
ProcessInfo scanProcess(int pid);
std::map<int, ProcessInfo> scanProcesses();
std::set<int> procPidSet(const std::map<int, ProcessInfo>& processes);
std::string decodeIpv4(const std::string& hex);
std::string decodeIpv6(const std::string& hex);
std::string endpointFromProc(const std::string& token, bool ipv6);
SocketSnapshot scanSockets();
SocketSnapshot scanSockets(const std::map<int, ProcessInfo>& processes);
PersistenceSnapshot scanPersistence(std::size_t maxEntries = 20000U,
                                    std::size_t maxPackageMetadataLines = 250000U);
std::map<std::string, std::string> scanSysctls();
std::map<std::string, std::string> scanCriticalFiles();
int readKernelTaint();
std::pair<unsigned long long, unsigned long long> readCpuTimes();
std::pair<unsigned long long, unsigned long long> readNetworkBytes();
Metrics readMetrics(const std::map<int, ProcessInfo>& processes, const SocketSnapshot& sockets,
                    int moduleCount, int mountCount, double elapsedSeconds,
                    unsigned long long& previousCpuTotal, unsigned long long& previousCpuIdle,
                    unsigned long long& previousRx, unsigned long long& previousTx);

} // namespace rescue
