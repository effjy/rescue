#include "rescue/resource_meter_inventory.hpp"
#include "rescue/util.hpp"


#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstring>
#include <dirent.h>
#include <fstream>
#include <functional>
#include <linux/genetlink.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/taskstats.h>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>
#include <sys/socket.h>
#include <tuple>
#include <unistd.h>

namespace rescue {
namespace {

constexpr std::size_t kNetlinkBufferBytes = 256U * 1024U;


enum class ValueSemantics { Counter, Gauge, Metadata };

ValueSemantics valueSemantics(const ResourceMeterRecord& record, const std::string& key) {
    if (record.family == "cgroup-v2-memory") {
        if (key == "pgfault" || key == "pgmajfault") return ValueSemantics::Counter;
        return ValueSemantics::Gauge;
    }
    if (record.family == "block-stats" && key == "ios_in_progress") return ValueSemantics::Gauge;
    if (record.family == "rtnetlink" && key == "ifindex") return ValueSemantics::Metadata;
    if (record.family == "cgroup-v2-io" && key == "device_count") return ValueSemantics::Gauge;
    if (record.family == "taskstats" && key == "version") return ValueSemantics::Metadata;
    return ValueSemantics::Counter;
}

std::uint64_t absoluteDifference(std::uint64_t left, std::uint64_t right) {
    return left >= right ? left - right : right - left;
}

std::size_t align4(std::size_t value) {
    return (value + 3U) & ~std::size_t{3U};
}

std::int64_t unixMillisecondsNow() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
}


bool parseU64(std::string_view value, std::uint64_t& parsed) {
    if (value.empty()) return false;
    const char* begin = value.data();
    const char* end = value.data() + value.size();
    const auto result = std::from_chars(begin, end, parsed);
    return result.ec == std::errc{} && result.ptr == end;
}

ResourceMeterCoverageState stateForOpenFailure(const std::string& path,
                                                std::string& reason) {
    errno = 0;
    if (::access(path.c_str(), F_OK) != 0) {
        const int failure = errno;
        if (failure == ENOENT || failure == ENOTDIR) {
            reason = "meter interface is not exported on this host";
            return ResourceMeterCoverageState::Unsupported;
        }
        if (failure == EACCES || failure == EPERM) {
            reason = "meter interface exists but is not accessible";
            return ResourceMeterCoverageState::Inaccessible;
        }
    }
    reason = "meter interface could not be read";
    return ResourceMeterCoverageState::Indeterminate;
}

bool readBoundedText(const std::string& path, std::size_t maximumBytes,
                     std::string& text, ResourceMeterCoverageState& state,
                     std::string& reason) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        state = stateForOpenFailure(path, reason);
        return false;
    }
    text.clear();
    text.reserve(std::min<std::size_t>(maximumBytes, 4096U));
    std::array<char, 4096U> buffer{};
    while (input) {
        input.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
        const auto got = input.gcount();
        if (got > 0) {
            const auto count = static_cast<std::size_t>(got);
            if (text.size() > maximumBytes - std::min(maximumBytes, count)) {
                state = ResourceMeterCoverageState::Bounded;
                reason = "meter interface exceeded the configured read bound";
                return false;
            }
            if (text.size() + count > maximumBytes) {
                state = ResourceMeterCoverageState::Bounded;
                reason = "meter interface exceeded the configured read bound";
                return false;
            }
            text.append(buffer.data(), count);
        }
    }
    if (!input.eof()) {
        state = ResourceMeterCoverageState::Indeterminate;
        reason = "meter interface read failed before EOF";
        return false;
    }
    state = ResourceMeterCoverageState::Observed;
    reason = "meter interface was sampled within the configured bound";
    return true;
}

std::map<std::string, std::uint64_t> parseSimpleKeyValueLines(
    const std::string& text, const std::set<std::string>& accepted) {
    std::map<std::string, std::uint64_t> values;
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string key;
        std::string raw;
        if (!(fields >> key >> raw) || accepted.find(key) == accepted.end()) continue;
        std::uint64_t value = 0U;
        if (parseU64(raw, value)) values[key] = value;
    }
    return values;
}

std::map<std::string, std::uint64_t> parseIoStat(const std::string& text) {
    static const std::set<std::string> accepted{
        "rbytes", "wbytes", "rios", "wios", "dbytes", "dios"};
    std::map<std::string, std::uint64_t> totals{{"device_count", 0U}};
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string token;
        if (!(fields >> token)) continue; // device major:minor
        ++totals["device_count"];
        while (fields >> token) {
            const auto separator = token.find('=');
            if (separator == std::string::npos) continue;
            const std::string key = token.substr(0U, separator);
            if (accepted.find(key) == accepted.end()) continue;
            std::uint64_t value = 0U;
            if (!parseU64(std::string_view(token).substr(separator + 1U), value)) continue;
            const auto current = totals.find(key);
            if (current == totals.end()) totals.emplace(key, value);
            else if (std::numeric_limits<std::uint64_t>::max() - current->second >= value)
                current->second += value;
            else
                current->second = std::numeric_limits<std::uint64_t>::max();
        }
    }
    return totals;
}

std::map<std::string, std::uint64_t> parsePsi(const std::string& text) {
    std::map<std::string, std::uint64_t> values;
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string scope;
        if (!(fields >> scope) || (scope != "some" && scope != "full")) continue;
        std::string token;
        while (fields >> token) {
            const auto separator = token.find('=');
            if (separator == std::string::npos) continue;
            const std::string key = token.substr(0U, separator);
            if (key != "total") continue;
            std::uint64_t value = 0U;
            if (parseU64(std::string_view(token).substr(separator + 1U), value)) {
                values[scope + "_total_usec"] = value;
            }
        }
    }
    return values;
}

bool safeCgroupPath(const std::string& value) {
    if (value.empty() || value.front() != '/') return false;
    if (value.find('\n') != std::string::npos || value.find('\r') != std::string::npos ||
        value.find('\0') != std::string::npos) return false;
    std::istringstream input(value);
    std::string component;
    while (std::getline(input, component, '/')) {
        if (component == "..") return false;
    }
    return true;
}

std::string cgroupDirectory(const std::string& root, const std::string& cgroup) {
    if (cgroup == "/") return root;
    return root + cgroup;
}

std::uint64_t readProcessStartTimeTicksAtRoot(const std::string& procRoot, int pid) {
    if (pid <= 0) return 0U;
    std::ifstream stat(procRoot + "/" + std::to_string(pid) + "/stat");
    std::string line;
    if (!stat || !std::getline(stat, line)) return 0U;
    std::uint64_t start = 0U;
    return parseProcessStartTimeTicks(line, start) ? start : 0U;
}

ResourceMeterPrincipalSetState principalStateForCoverage(ResourceMeterCoverageState state) {
    switch (state) {
        case ResourceMeterCoverageState::Inaccessible: return ResourceMeterPrincipalSetState::Inaccessible;
        case ResourceMeterCoverageState::Unsupported: return ResourceMeterPrincipalSetState::Unsupported;
        case ResourceMeterCoverageState::Bounded: return ResourceMeterPrincipalSetState::Bounded;
        default: return ResourceMeterPrincipalSetState::Indeterminate;
    }
}

ResourceMeterPrincipalSet collectCgroupPrincipalSet(
    const std::string& cgroup,
    const std::map<int, ProcessInfo>& processes,
    const ResourceMeterLimits& limits,
    const ResourceMeterRoots& roots) {
    ResourceMeterPrincipalSet set;
    set.id = "cgroup.principals:" + cgroup;
    set.cgroup = cgroup;
    set.source = cgroupDirectory(roots.cgroupRoot, cgroup) + "/cgroup.procs";

    std::string text;
    ResourceMeterCoverageState coverage = ResourceMeterCoverageState::Indeterminate;
    std::string coverageReason;
    if (!readBoundedText(set.source, limits.maximumFileBytes, text, coverage, coverageReason)) {
        set.state = principalStateForCoverage(coverage);
        set.reason = "cgroup principal membership unavailable: " + coverageReason;
        return set;
    }

    std::set<int> memberPids;
    std::istringstream input(text);
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty()) continue;
        std::uint64_t rawPid = 0U;
        if (!parseU64(line, rawPid) || rawPid == 0U ||
            rawPid > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
            ++set.unresolvedMembers;
            continue;
        }
        memberPids.insert(static_cast<int>(rawPid));
    }

    for (const int pid : memberPids) {
        if (set.principals.size() >= limits.maximumPrincipalsPerSet) {
            ++set.omittedPrincipals;
            continue;
        }
        const auto current = processes.find(pid);
        if (current == processes.end() || current->second.startTimeTicks == 0U ||
            current->second.uid < 0 || current->second.cgroup != cgroup) {
            ++set.unresolvedMembers;
            continue;
        }
        const std::uint64_t liveStart = readProcessStartTimeTicksAtRoot(roots.procRoot, pid);
        if (liveStart == 0U || liveStart != current->second.startTimeTicks) {
            ++set.unresolvedMembers;
            continue;
        }
        ResourceMeterPrincipal principal;
        principal.pid = pid;
        principal.startTimeTicks = current->second.startTimeTicks;
        principal.uid = current->second.uid;
        principal.processName = current->second.name;
        principal.executable = current->second.exe;
        set.principals.push_back(std::move(principal));
    }

    if (set.omittedPrincipals > 0U) {
        set.state = ResourceMeterPrincipalSetState::Bounded;
        set.reason = "cgroup membership exceeded the configured principal-set bound; quantitative attribution is not claimed";
    } else if (set.unresolvedMembers > 0U) {
        set.state = ResourceMeterPrincipalSetState::Indeterminate;
        set.reason = "one or more cgroup.procs members could not be joined to the same exact live process generation";
    } else if (set.principals.empty()) {
        set.state = ResourceMeterPrincipalSetState::NoLivePrincipals;
        set.reason = "cgroup.procs contained no live members at the attribution sample";
    } else {
        set.state = ResourceMeterPrincipalSetState::Exact;
        set.reason = "cgroup.procs members were joined to exact live PID/start-time process generations";
    }
    return set;
}

void addRecord(ResourceMeterInventory& inventory, ResourceMeterRecord record,
               const ResourceMeterLimits& limits) {
    if (inventory.records.size() >= limits.maximumRecords) {
        ++inventory.omittedRecords;
        return;
    }
    inventory.records.push_back(std::move(record));
}

ResourceMeterRecord fileRecord(const std::string& id, const std::string& family,
                               const std::string& domain, const std::string& source,
                               const ResourceMeterLimits& limits,
                               const std::function<std::map<std::string, std::uint64_t>(const std::string&)>& parser) {
    ResourceMeterRecord record;
    record.id = id;
    record.family = family;
    record.domain = domain;
    record.source = source;
    std::string text;
    if (!readBoundedText(source, limits.maximumFileBytes, text, record.state, record.reason)) {
        return record;
    }
    record.values = parser(text);
    if (record.values.empty()) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = "meter interface was readable but no required counters parsed";
    }
    return record;
}

ResourceMeterRecord cgroupCpuRecord(const std::string& cgroup,
                                    const ResourceMeterRoots& roots,
                                    const ResourceMeterLimits& limits) {
    const std::string path = cgroupDirectory(roots.cgroupRoot, cgroup) + "/cpu.stat";
    static const std::set<std::string> keys{
        "usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled",
        "throttled_usec", "nr_bursts", "burst_usec"};
    return fileRecord("cgroup.cpu:" + cgroup, "cgroup-v2-cpu", "cpu", path, limits,
                      [](const std::string& text) { return parseSimpleKeyValueLines(text, keys); });
}

ResourceMeterRecord cgroupIoRecord(const std::string& cgroup,
                                   const ResourceMeterRoots& roots,
                                   const ResourceMeterLimits& limits) {
    const std::string path = cgroupDirectory(roots.cgroupRoot, cgroup) + "/io.stat";
    return fileRecord("cgroup.io:" + cgroup, "cgroup-v2-io", "block", path, limits,
                      [](const std::string& text) { return parseIoStat(text); });
}

ResourceMeterRecord cgroupMemoryRecord(const std::string& cgroup,
                                       const ResourceMeterRoots& roots,
                                       const ResourceMeterLimits& limits) {
    ResourceMeterRecord record;
    record.id = "cgroup.memory:" + cgroup;
    record.family = "cgroup-v2-memory";
    record.domain = "memory";
    const std::string directory = cgroupDirectory(roots.cgroupRoot, cgroup);
    record.source = directory + "/memory.current+memory.stat";
    std::string currentText;
    ResourceMeterCoverageState state = ResourceMeterCoverageState::Indeterminate;
    std::string reason;
    if (!readBoundedText(directory + "/memory.current", limits.maximumFileBytes,
                         currentText, state, reason)) {
        record.state = state;
        record.reason = reason;
        return record;
    }
    std::uint64_t current = 0U;
    while (!currentText.empty() && (currentText.back() == '\n' || currentText.back() == '\r' ||
                                     currentText.back() == ' ' || currentText.back() == '\t')) {
        currentText.pop_back();
    }
    if (!parseU64(currentText, current)) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = "memory.current was readable but not a valid integer";
        return record;
    }
    std::string statText;
    if (!readBoundedText(directory + "/memory.stat", limits.maximumFileBytes,
                         statText, state, reason)) {
        record.state = state;
        record.reason = reason;
        return record;
    }
    static const std::set<std::string> keys{
        "anon", "file", "file_dirty", "file_writeback", "pgfault", "pgmajfault"};
    record.values = parseSimpleKeyValueLines(statText, keys);
    record.values["current_bytes"] = current;
    record.state = ResourceMeterCoverageState::Observed;
    record.reason = "memory.current and selected memory.stat counters were sampled";
    return record;
}

ResourceMeterRecord psiRecord(const std::string& id, const std::string& domain,
                              const std::string& path,
                              const ResourceMeterLimits& limits) {
    return fileRecord(id, "psi", domain, path, limits,
                      [](const std::string& text) { return parsePsi(text); });
}

ResourceMeterRecord taskstatsRecord() {
    ResourceMeterRecord record;
    record.id = "taskstats:self";
    record.family = "taskstats";
    record.domain = "cpu+block";
    record.source = "generic-netlink:TASKSTATS_CMD_GET:self";

    const int descriptor = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (descriptor < 0) {
        record.state = (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)
            ? ResourceMeterCoverageState::Unsupported
            : ((errno == EACCES || errno == EPERM) ? ResourceMeterCoverageState::Inaccessible
                                                   : ResourceMeterCoverageState::Indeterminate);
        record.reason = std::string("taskstats generic-netlink socket failed: ") + std::strerror(errno);
        return record;
    }

    auto sendRequest = [&](std::uint16_t type, std::uint8_t command,
                           std::uint16_t attrType, const void* attrData,
                           std::size_t attrSize, std::uint32_t sequence) -> bool {
        std::array<unsigned char, 512U> request{};
        auto* header = reinterpret_cast<nlmsghdr*>(request.data());
        auto* generic = reinterpret_cast<genlmsghdr*>(request.data() + NLMSG_HDRLEN);
        const std::size_t attrOffset = NLMSG_HDRLEN + GENL_HDRLEN;
        auto* attr = reinterpret_cast<nlattr*>(request.data() + attrOffset);
        attr->nla_type = attrType;
        attr->nla_len = static_cast<std::uint16_t>(sizeof(nlattr) + attrSize);
        std::memcpy(request.data() + attrOffset + sizeof(nlattr), attrData, attrSize);
        const std::size_t length = attrOffset + align4(attr->nla_len);
        header->nlmsg_len = static_cast<std::uint32_t>(length);
        header->nlmsg_type = type;
        header->nlmsg_flags = NLM_F_REQUEST;
        header->nlmsg_seq = sequence;
        header->nlmsg_pid = 0U;
        generic->cmd = command;
        generic->version = 1U;
        sockaddr_nl address{};
        address.nl_family = AF_NETLINK;
        return ::sendto(descriptor, request.data(), length, 0,
                        reinterpret_cast<sockaddr*>(&address), sizeof(address)) ==
               static_cast<ssize_t>(length);
    };

    auto receive = [&](std::uint32_t sequence, std::vector<unsigned char>& bytes,
                       int& kernelError) -> bool {
        bytes.resize(kNetlinkBufferBytes);
        const ssize_t received = ::recv(descriptor, bytes.data(), bytes.size(), 0);
        if (received < 0) return false;
        bytes.resize(static_cast<std::size_t>(received));
        for (std::size_t offset = 0U; offset + NLMSG_HDRLEN <= bytes.size();) {
            const auto* header = reinterpret_cast<const nlmsghdr*>(bytes.data() + offset);
            if (header->nlmsg_len < NLMSG_HDRLEN || offset + header->nlmsg_len > bytes.size()) return false;
            if (header->nlmsg_seq == sequence && header->nlmsg_type == NLMSG_ERROR) {
                if (header->nlmsg_len < NLMSG_HDRLEN + sizeof(nlmsgerr)) return false;
                const auto* error = reinterpret_cast<const nlmsgerr*>(bytes.data() + offset + NLMSG_HDRLEN);
                kernelError = error->error;
                return error->error == 0;
            }
            offset += align4(header->nlmsg_len);
        }
        return true;
    };

    std::uint16_t familyId = 0U;
    const char familyName[] = TASKSTATS_GENL_NAME;
    const std::uint32_t familySequence = 0x52535631U;
    if (!sendRequest(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, CTRL_ATTR_FAMILY_NAME,
                     familyName, sizeof(familyName), familySequence)) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = std::string("taskstats family request send failed: ") + std::strerror(errno);
        ::close(descriptor);
        return record;
    }
    std::vector<unsigned char> response;
    int kernelError = 0;
    if (!receive(familySequence, response, kernelError)) {
        if (kernelError == -ENOENT) {
            record.state = ResourceMeterCoverageState::Unsupported;
            record.reason = "taskstats generic-netlink family is unavailable";
        } else if (kernelError == -EACCES || kernelError == -EPERM) {
            record.state = ResourceMeterCoverageState::Inaccessible;
            record.reason = "taskstats family discovery was denied";
        } else {
            record.state = ResourceMeterCoverageState::Indeterminate;
            record.reason = "taskstats family discovery failed";
        }
        ::close(descriptor);
        return record;
    }
    for (std::size_t offset = 0U; offset + NLMSG_HDRLEN + GENL_HDRLEN <= response.size();) {
        const auto* header = reinterpret_cast<const nlmsghdr*>(response.data() + offset);
        if (header->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN || offset + header->nlmsg_len > response.size()) break;
        if (header->nlmsg_seq == familySequence && header->nlmsg_type == GENL_ID_CTRL) {
            std::size_t attrOffset = offset + NLMSG_HDRLEN + GENL_HDRLEN;
            const std::size_t end = offset + header->nlmsg_len;
            while (attrOffset + sizeof(nlattr) <= end) {
                const auto* attr = reinterpret_cast<const nlattr*>(response.data() + attrOffset);
                if (attr->nla_len < sizeof(nlattr) || attrOffset + attr->nla_len > end) break;
                if ((attr->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
                    attr->nla_len >= sizeof(nlattr) + sizeof(std::uint16_t)) {
                    std::memcpy(&familyId, response.data() + attrOffset + sizeof(nlattr),
                                sizeof(familyId));
                }
                attrOffset += align4(attr->nla_len);
            }
        }
        offset += align4(header->nlmsg_len);
    }
    if (familyId == 0U) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = "taskstats family discovery returned no family id";
        ::close(descriptor);
        return record;
    }

    const std::uint32_t pid = static_cast<std::uint32_t>(::getpid());
    const std::uint32_t statsSequence = 0x52535632U;
    if (!sendRequest(familyId, TASKSTATS_CMD_GET, TASKSTATS_CMD_ATTR_PID,
                     &pid, sizeof(pid), statsSequence)) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = std::string("taskstats self request send failed: ") + std::strerror(errno);
        ::close(descriptor);
        return record;
    }
    response.clear();
    kernelError = 0;
    if (!receive(statsSequence, response, kernelError)) {
        if (kernelError == -EACCES || kernelError == -EPERM) {
            record.state = ResourceMeterCoverageState::Inaccessible;
            record.reason = "taskstats self accounting request was denied";
        } else if (kernelError == -ENOENT || kernelError == -EOPNOTSUPP) {
            record.state = ResourceMeterCoverageState::Unsupported;
            record.reason = "taskstats self accounting is unsupported";
        } else {
            record.state = ResourceMeterCoverageState::Indeterminate;
            record.reason = "taskstats self accounting request failed";
        }
        ::close(descriptor);
        return record;
    }

    bool found = false;
    for (std::size_t offset = 0U; offset + NLMSG_HDRLEN + GENL_HDRLEN <= response.size();) {
        const auto* header = reinterpret_cast<const nlmsghdr*>(response.data() + offset);
        if (header->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN || offset + header->nlmsg_len > response.size()) break;
        if (header->nlmsg_seq == statsSequence && header->nlmsg_type == familyId) {
            std::size_t attrOffset = offset + NLMSG_HDRLEN + GENL_HDRLEN;
            const std::size_t end = offset + header->nlmsg_len;
            while (attrOffset + sizeof(nlattr) <= end) {
                const auto* attr = reinterpret_cast<const nlattr*>(response.data() + attrOffset);
                if (attr->nla_len < sizeof(nlattr) || attrOffset + attr->nla_len > end) break;
                const std::uint16_t type = attr->nla_type & NLA_TYPE_MASK;
                if (type == TASKSTATS_TYPE_AGGR_PID || type == TASKSTATS_TYPE_AGGR_TGID) {
                    std::size_t nestedOffset = attrOffset + sizeof(nlattr);
                    const std::size_t nestedEnd = attrOffset + attr->nla_len;
                    while (nestedOffset + sizeof(nlattr) <= nestedEnd) {
                        const auto* nested = reinterpret_cast<const nlattr*>(response.data() + nestedOffset);
                        if (nested->nla_len < sizeof(nlattr) || nestedOffset + nested->nla_len > nestedEnd) break;
                        if ((nested->nla_type & NLA_TYPE_MASK) == TASKSTATS_TYPE_STATS &&
                            nested->nla_len >= sizeof(nlattr) + sizeof(taskstats)) {
                            taskstats stats{};
                            std::memcpy(&stats, response.data() + nestedOffset + sizeof(nlattr),
                                        sizeof(stats));
                            record.values["version"] = stats.version;
                            record.values["ac_utime_usec"] = stats.ac_utime;
                            record.values["ac_stime_usec"] = stats.ac_stime;
                            record.values["cpu_delay_total_ns"] = stats.cpu_delay_total;
                            record.values["blkio_delay_total_ns"] = stats.blkio_delay_total;
                            record.values["read_bytes"] = stats.read_bytes;
                            record.values["write_bytes"] = stats.write_bytes;
                            record.values["cancelled_write_bytes"] = stats.cancelled_write_bytes;
                            found = true;
                        }
                        nestedOffset += align4(nested->nla_len);
                    }
                }
                attrOffset += align4(attr->nla_len);
            }
        }
        offset += align4(header->nlmsg_len);
    }
    ::close(descriptor);
    if (!found) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = "taskstats reply contained no TASKSTATS_TYPE_STATS payload";
        return record;
    }
    record.state = ResourceMeterCoverageState::Observed;
    record.reason = "taskstats self accounting sampled through generic netlink";
    return record;
}

std::vector<ResourceMeterRecord> rtnetlinkRecords(const ResourceMeterLimits& limits,
                                                  std::uint64_t& considered,
                                                  std::uint64_t& sampled,
                                                  std::uint64_t& omitted) {
    std::vector<ResourceMeterRecord> records;
    const int descriptor = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (descriptor < 0) {
        ResourceMeterRecord record;
        record.id = "rtnetlink:interfaces";
        record.family = "rtnetlink";
        record.domain = "network";
        record.source = "NETLINK_ROUTE:RTM_GETLINK";
        record.state = (errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT)
            ? ResourceMeterCoverageState::Unsupported
            : ((errno == EACCES || errno == EPERM) ? ResourceMeterCoverageState::Inaccessible
                                                   : ResourceMeterCoverageState::Indeterminate);
        record.reason = std::string("rtnetlink socket failed: ") + std::strerror(errno);
        records.push_back(std::move(record));
        return records;
    }

    struct Request {
        nlmsghdr header;
        ifinfomsg message;
    } request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.nlmsg_seq = 0x52535633U;
    request.message.ifi_family = AF_UNSPEC;
    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    if (::sendto(descriptor, &request, request.header.nlmsg_len, 0,
                 reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0) {
        ResourceMeterRecord record;
        record.id = "rtnetlink:interfaces";
        record.family = "rtnetlink";
        record.domain = "network";
        record.source = "NETLINK_ROUTE:RTM_GETLINK";
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = std::string("RTM_GETLINK request failed: ") + std::strerror(errno);
        records.push_back(std::move(record));
        ::close(descriptor);
        return records;
    }

    bool done = false;
    std::array<unsigned char, kNetlinkBufferBytes> buffer{};
    while (!done) {
        const ssize_t received = ::recv(descriptor, buffer.data(), buffer.size(), 0);
        if (received < 0) {
            if (errno == EINTR) continue;
            break;
        }
        std::size_t offset = 0U;
        const std::size_t size = static_cast<std::size_t>(received);
        while (offset + NLMSG_HDRLEN <= size) {
            const auto* header = reinterpret_cast<const nlmsghdr*>(buffer.data() + offset);
            if (header->nlmsg_len < NLMSG_HDRLEN || offset + header->nlmsg_len > size) {
                done = true;
                break;
            }
            if (header->nlmsg_type == NLMSG_DONE) { done = true; break; }
            if (header->nlmsg_type == NLMSG_ERROR) { done = true; break; }
            if (header->nlmsg_type == RTM_NEWLINK &&
                header->nlmsg_len >= NLMSG_LENGTH(sizeof(ifinfomsg))) {
                ++considered;
                const auto* info = reinterpret_cast<const ifinfomsg*>(
                    buffer.data() + offset + NLMSG_HDRLEN);
                std::string name = "ifindex-" + std::to_string(info->ifi_index);
                bool haveStats = false;
                rtnl_link_stats64 stats64{};
                std::size_t attrOffset = offset + NLMSG_ALIGN(NLMSG_LENGTH(sizeof(ifinfomsg)));
                const std::size_t end = offset + header->nlmsg_len;
                while (attrOffset + sizeof(rtattr) <= end) {
                    const auto* attr = reinterpret_cast<const rtattr*>(buffer.data() + attrOffset);
                    if (attr->rta_len < sizeof(rtattr) || attrOffset + attr->rta_len > end) break;
                    const void* data = buffer.data() + attrOffset + sizeof(rtattr);
                    const std::size_t payload = attr->rta_len - sizeof(rtattr);
                    if (attr->rta_type == IFLA_IFNAME && payload > 0U) {
                        const char* chars = static_cast<const char*>(data);
                        const std::size_t length = strnlen(chars, payload);
                        name.assign(chars, length);
                    } else if (attr->rta_type == IFLA_STATS64 && payload >= sizeof(stats64)) {
                        std::memcpy(&stats64, data, sizeof(stats64));
                        haveStats = true;
                    } else if (attr->rta_type == IFLA_STATS && !haveStats &&
                               payload >= sizeof(rtnl_link_stats)) {
                        rtnl_link_stats stats{};
                        std::memcpy(&stats, data, sizeof(stats));
                        stats64.rx_bytes = stats.rx_bytes;
                        stats64.tx_bytes = stats.tx_bytes;
                        stats64.rx_packets = stats.rx_packets;
                        stats64.tx_packets = stats.tx_packets;
                        stats64.rx_dropped = stats.rx_dropped;
                        stats64.tx_dropped = stats.tx_dropped;
                        haveStats = true;
                    }
                    attrOffset += RTA_ALIGN(attr->rta_len);
                }
                if (records.size() >= limits.maximumInterfaces) {
                    ++omitted;
                } else {
                    ResourceMeterRecord record;
                    record.id = "rtnetlink:" + name;
                    record.family = "rtnetlink";
                    record.domain = "network";
                    record.source = "NETLINK_ROUTE:RTM_GETLINK:" + name;
                    if (haveStats) {
                        record.state = ResourceMeterCoverageState::Observed;
                        record.reason = "interface statistics sampled from rtnetlink";
                        record.values = {{"ifindex", static_cast<std::uint64_t>(std::max(info->ifi_index, 0))},
                                         {"rx_bytes", stats64.rx_bytes}, {"tx_bytes", stats64.tx_bytes},
                                         {"rx_packets", stats64.rx_packets}, {"tx_packets", stats64.tx_packets},
                                         {"rx_dropped", stats64.rx_dropped}, {"tx_dropped", stats64.tx_dropped}};
                        ++sampled;
                    } else {
                        record.state = ResourceMeterCoverageState::Indeterminate;
                        record.reason = "interface was enumerated but no standard link-statistics attribute was present";
                    }
                    records.push_back(std::move(record));
                }
            }
            offset += NLMSG_ALIGN(header->nlmsg_len);
        }
    }
    ::close(descriptor);
    if (records.empty()) {
        ResourceMeterRecord record;
        record.id = "rtnetlink:interfaces";
        record.family = "rtnetlink";
        record.domain = "network";
        record.source = "NETLINK_ROUTE:RTM_GETLINK";
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = "rtnetlink enumeration returned no interface records";
        records.push_back(std::move(record));
    }
    return records;
}

std::vector<std::string> directoryEntries(const std::string& path) {
    std::vector<std::string> result;
    DIR* directory = ::opendir(path.c_str());
    if (!directory) return result;
    while (dirent* entry = ::readdir(directory)) {
        if (entry->d_name[0] == '.') continue;
        result.emplace_back(entry->d_name);
    }
    ::closedir(directory);
    std::sort(result.begin(), result.end());
    return result;
}

ResourceMeterRecord blockRecord(const std::string& device,
                                const ResourceMeterRoots& roots,
                                const ResourceMeterLimits& limits) {
    ResourceMeterRecord record;
    record.id = "block:" + device;
    record.family = "block-stats";
    record.domain = "block";
    record.source = roots.blockClassRoot + "/" + device + "/stat";
    std::string text;
    if (!readBoundedText(record.source, limits.maximumFileBytes, text, record.state, record.reason)) {
        return record;
    }
    std::istringstream fields(text);
    std::array<std::uint64_t, 17U> values{};
    std::size_t count = 0U;
    while (count < values.size() && fields >> values[count]) ++count;
    if (count < 11U) {
        record.state = ResourceMeterCoverageState::Indeterminate;
        record.reason = "block stat line contained fewer than the required 11 counters";
        return record;
    }
    record.values = {{"reads_completed", values[0]}, {"sectors_read", values[2]},
                     {"read_time_ms", values[3]}, {"writes_completed", values[4]},
                     {"sectors_written", values[6]}, {"write_time_ms", values[7]},
                     {"ios_in_progress", values[8]}, {"io_time_ms", values[9]},
                     {"weighted_io_time_ms", values[10]}};
    if (count >= 15U) {
        record.values["discards_completed"] = values[11];
        record.values["sectors_discarded"] = values[13];
    }
    if (count >= 17U) record.values["flushes_completed"] = values[15];
    record.state = ResourceMeterCoverageState::Observed;
    record.reason = "block-device statistics sampled from sysfs";
    return record;
}

bool hasState(const ResourceMeterInventory& inventory, ResourceMeterCoverageState state) {
    return std::any_of(inventory.records.begin(), inventory.records.end(),
                       [state](const ResourceMeterRecord& record) { return record.state == state; });
}

} // namespace

const char* resourceMeterCoverageStateName(ResourceMeterCoverageState state) {
    switch (state) {
        case ResourceMeterCoverageState::Observed: return "observed";
        case ResourceMeterCoverageState::Supported: return "supported";
        case ResourceMeterCoverageState::Inaccessible: return "inaccessible";
        case ResourceMeterCoverageState::Unsupported: return "unsupported";
        case ResourceMeterCoverageState::Bounded: return "bounded";
        case ResourceMeterCoverageState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* resourceMeterDeltaStateName(ResourceMeterDeltaState state) {
    switch (state) {
        case ResourceMeterDeltaState::CounterDelta: return "counter-delta";
        case ResourceMeterDeltaState::Unchanged: return "unchanged";
        case ResourceMeterDeltaState::GaugeIncrease: return "gauge-increase";
        case ResourceMeterDeltaState::GaugeDecrease: return "gauge-decrease";
        case ResourceMeterDeltaState::ResetOrWrap: return "reset-or-wrap";
        case ResourceMeterDeltaState::NotComparable: return "not-comparable";
    }
    return "not-comparable";
}

const char* resourceMeterPrincipalSetStateName(ResourceMeterPrincipalSetState state) {
    switch (state) {
        case ResourceMeterPrincipalSetState::Exact: return "exact";
        case ResourceMeterPrincipalSetState::NoLivePrincipals: return "no-live-principals";
        case ResourceMeterPrincipalSetState::Inaccessible: return "inaccessible";
        case ResourceMeterPrincipalSetState::Unsupported: return "unsupported";
        case ResourceMeterPrincipalSetState::Bounded: return "bounded";
        case ResourceMeterPrincipalSetState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* resourceMeterScopeDeltaBindingStateName(ResourceMeterScopeDeltaBindingState state) {
    switch (state) {
        case ResourceMeterScopeDeltaBindingState::NotApplicable: return "not-applicable";
        case ResourceMeterScopeDeltaBindingState::StableExact: return "stable-exact";
        case ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds: return "no-live-at-both-ends";
        case ResourceMeterScopeDeltaBindingState::PrincipalSetChanged: return "principal-set-changed";
        case ResourceMeterScopeDeltaBindingState::AttributionUnavailable: return "attribution-unavailable";
        case ResourceMeterScopeDeltaBindingState::NotComparable: return "not-comparable";
    }
    return "not-comparable";
}

namespace {

using PrincipalIdentity = std::tuple<int, std::uint64_t, int>;

std::set<PrincipalIdentity> principalIdentities(const ResourceMeterPrincipalSet& set) {
    std::set<PrincipalIdentity> result;
    for (const auto& principal : set.principals) {
        result.emplace(principal.pid, principal.startTimeTicks, principal.uid);
    }
    return result;
}

bool membershipComparable(ResourceMeterPrincipalSetState state) {
    return state == ResourceMeterPrincipalSetState::Exact ||
           state == ResourceMeterPrincipalSetState::NoLivePrincipals;
}

} // namespace

void deriveResourceMeterDeltaWindow(const ResourceMeterInventory& previous,
                                    ResourceMeterInventory& current) {
    current.previousSampledUnixMs = previous.sampledUnixMs;
    current.deltaWindowMs = 0U;
    current.deltaWindowReady = false;
    current.deltaWindowBounded = false;
    current.deltaValuesCompared = 0U;
    current.resetOrWrapValues = 0U;
    current.gaugeChanges = 0U;
    current.deltaOmittedValues = 0U;
    for (auto& record : current.records) {
        record.deltas.clear();
        record.scopeDeltaBindingPrincipalSetId.clear();
        record.previousPrincipalCount = 0U;
        record.currentPrincipalCount = 0U;
        if (record.principalSetId.empty()) {
            record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NotApplicable;
            record.scopeDeltaBindingReason =
                "meter is not scoped to a cgroup principal-set witness";
        } else {
            record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NotComparable;
            record.scopeDeltaBindingReason =
                "no bounded comparable meter delta window is available";
        }
    }

    if (previous.sampledUnixMs <= 0 || current.sampledUnixMs <= previous.sampledUnixMs) return;
    const auto signedWindow = current.sampledUnixMs - previous.sampledUnixMs;
    current.deltaWindowMs = static_cast<std::uint64_t>(signedWindow);
    if (signedWindow > kResourceMeterMaximumDeltaWindowMs) {
        current.deltaWindowBounded = true;
        return;
    }
    current.deltaWindowReady = true;

    std::map<std::string, const ResourceMeterRecord*> prior;
    for (const auto& record : previous.records) prior.emplace(record.id, &record);
    std::map<std::string, const ResourceMeterPrincipalSet*> priorSets;
    for (const auto& set : previous.principalSets) priorSets.emplace(set.id, &set);
    std::map<std::string, const ResourceMeterPrincipalSet*> currentSets;
    for (const auto& set : current.principalSets) currentSets.emplace(set.id, &set);

    for (auto& record : current.records) {
        const auto found = prior.find(record.id);
        if (found == prior.end()) continue;
        const ResourceMeterRecord& old = *found->second;
        if (record.state != ResourceMeterCoverageState::Observed ||
            old.state != ResourceMeterCoverageState::Observed ||
            record.family != old.family || record.domain != old.domain ||
            record.source != old.source) continue;

        if (!record.principalSetId.empty()) {
            if (old.principalSetId != record.principalSetId) {
                record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NotComparable;
                record.scopeDeltaBindingReason =
                    "cgroup meter principal-set identity changed between sample endpoints";
            } else {
                const auto priorSet = priorSets.find(record.principalSetId);
                const auto currentSet = currentSets.find(record.principalSetId);
                if (priorSet == priorSets.end() || currentSet == currentSets.end()) {
                    record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NotComparable;
                    record.scopeDeltaBindingReason =
                        "principal-set witness is missing from one sample endpoint";
                } else {
                    const ResourceMeterPrincipalSet& before = *priorSet->second;
                    const ResourceMeterPrincipalSet& after = *currentSet->second;
                    record.previousPrincipalCount = before.principals.size();
                    record.currentPrincipalCount = after.principals.size();
                    if (before.state == ResourceMeterPrincipalSetState::Exact &&
                        after.state == ResourceMeterPrincipalSetState::Exact) {
                        if (principalIdentities(before) == principalIdentities(after)) {
                            record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::StableExact;
                            record.scopeDeltaBindingPrincipalSetId = record.principalSetId;
                            record.scopeDeltaBindingReason =
                                "same exact PID/start/UID cgroup membership set was observed at both delta-window endpoints";
                        } else {
                            record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::PrincipalSetChanged;
                            record.scopeDeltaBindingReason =
                                "exact cgroup principal membership changed within the meter delta window; no stable-set binding is claimed";
                        }
                    } else if (before.state == ResourceMeterPrincipalSetState::NoLivePrincipals &&
                               after.state == ResourceMeterPrincipalSetState::NoLivePrincipals) {
                        record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds;
                        record.scopeDeltaBindingReason =
                            "no live cgroup principals were observed at either endpoint; deferred or kernel work is not inferred";
                    } else if (membershipComparable(before.state) && membershipComparable(after.state)) {
                        record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::PrincipalSetChanged;
                        record.scopeDeltaBindingReason =
                            "cgroup membership changed between exact/empty endpoint states; no stable-set binding is claimed";
                    } else {
                        record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::AttributionUnavailable;
                        record.scopeDeltaBindingReason =
                            std::string("principal attribution was not exact at both endpoints: previous=") +
                            resourceMeterPrincipalSetStateName(before.state) + ", current=" +
                            resourceMeterPrincipalSetStateName(after.state);
                    }
                }
            }
        }

        for (const auto& [key, value] : record.values) {
            const auto oldValue = old.values.find(key);
            if (oldValue == old.values.end()) continue;
            if (current.deltaValuesCompared >= kResourceMeterMaximumDeltaValues) {
                ++current.deltaOmittedValues;
                continue;
            }
            ResourceMeterValueDelta delta;
            delta.key = key;
            delta.previousValue = oldValue->second;
            delta.currentValue = value;
            const ValueSemantics semantics = valueSemantics(record, key);
            if (semantics == ValueSemantics::Metadata) {
                delta.state = ResourceMeterDeltaState::NotComparable;
            } else if (semantics == ValueSemantics::Gauge) {
                delta.magnitude = absoluteDifference(value, oldValue->second);
                if (value > oldValue->second) {
                    delta.state = ResourceMeterDeltaState::GaugeIncrease;
                    ++current.gaugeChanges;
                } else if (value < oldValue->second) {
                    delta.state = ResourceMeterDeltaState::GaugeDecrease;
                    ++current.gaugeChanges;
                } else {
                    delta.state = ResourceMeterDeltaState::Unchanged;
                }
            } else if (value < oldValue->second) {
                delta.state = ResourceMeterDeltaState::ResetOrWrap;
                ++current.resetOrWrapValues;
            } else {
                delta.magnitude = value - oldValue->second;
                delta.state = delta.magnitude == 0U ? ResourceMeterDeltaState::Unchanged
                                                   : ResourceMeterDeltaState::CounterDelta;
            }
            record.deltas.push_back(std::move(delta));
            ++current.deltaValuesCompared;
        }
    }
}

std::string resourceMeterFreshnessState(const ResourceMeterInventory& inventory,
                                        std::int64_t nowUnixMs,
                                        std::int64_t freshnessLimitMs) {
    if (inventory.sampledUnixMs <= 0 || nowUnixMs <= 0 || freshnessLimitMs <= 0) return "unknown";
    if (inventory.sampledUnixMs > nowUnixMs + 1000) return "future";
    const std::int64_t age = std::max<std::int64_t>(0, nowUnixMs - inventory.sampledUnixMs);
    return age <= freshnessLimitMs ? "fresh" : "stale";
}

std::map<ResourceMeterCoverageState, std::uint64_t> countResourceMeterCoverageStates(
    const ResourceMeterInventory& inventory) {
    std::map<ResourceMeterCoverageState, std::uint64_t> counts;
    for (const auto& record : inventory.records) ++counts[record.state];
    return counts;
}

std::map<std::string, std::uint64_t> countResourceMeterFamilies(
    const ResourceMeterInventory& inventory) {
    std::map<std::string, std::uint64_t> counts;
    for (const auto& record : inventory.records) ++counts[record.family];
    return counts;
}

std::map<ResourceMeterPrincipalSetState, std::uint64_t> countResourceMeterPrincipalSetStates(
    const ResourceMeterInventory& inventory) {
    std::map<ResourceMeterPrincipalSetState, std::uint64_t> counts;
    for (const auto& set : inventory.principalSets) ++counts[set.state];
    return counts;
}

std::map<ResourceMeterScopeDeltaBindingState, std::uint64_t> countResourceMeterScopeDeltaBindingStates(
    const ResourceMeterInventory& inventory) {
    std::map<ResourceMeterScopeDeltaBindingState, std::uint64_t> counts;
    for (const auto& record : inventory.records) ++counts[record.scopeDeltaBindingState];
    return counts;
}

bool validateResourceMeterInventory(const ResourceMeterInventory& inventory,
                                    std::string& error) {
    if (inventory.schemaVersion != kResourceMeterInventorySchemaVersion) {
        error = "unsupported RIVET resource-meter inventory schema";
        return false;
    }
    if (inventory.sampledUnixMs <= 0) {
        error = "RIVET resource-meter inventory has invalid sample time";
        return false;
    }
    if (inventory.records.size() > 1024U) {
        error = "RIVET resource-meter inventory exceeds record bound";
        return false;
    }
    if (inventory.principalSets.size() > kResourceMeterMaximumPrincipalSets) {
        error = "RIVET resource-meter principal-set inventory exceeds bound";
        return false;
    }
    if (inventory.previousSampledUnixMs < 0 ||
        (inventory.deltaWindowReady && (inventory.previousSampledUnixMs <= 0 || inventory.deltaWindowMs == 0U)) ||
        (inventory.deltaWindowReady && inventory.deltaWindowBounded) ||
        (inventory.deltaWindowBounded && inventory.deltaWindowMs <= static_cast<std::uint64_t>(kResourceMeterMaximumDeltaWindowMs)) ||
        inventory.deltaValuesCompared > kResourceMeterMaximumDeltaValues) {
        error = "RIVET resource-meter delta-window metadata is inconsistent";
        return false;
    }
    if (inventory.cgroupsSampled > inventory.cgroupsConsidered ||
        inventory.interfacesSampled > inventory.interfacesConsidered ||
        inventory.blockDevicesSampled > inventory.blockDevicesConsidered) {
        error = "RIVET resource-meter inventory counters are inconsistent";
        return false;
    }
    std::set<std::string> principalSetIds;
    for (const auto& set : inventory.principalSets) {
        const auto rawState = static_cast<std::uint32_t>(set.state);
        if (set.id.empty() || set.cgroup.empty() || set.source.empty() || set.reason.empty() ||
            !safeCgroupPath(set.cgroup) || !principalSetIds.insert(set.id).second ||
            set.principals.size() > kResourceMeterMaximumPrincipalsPerSet ||
            rawState > static_cast<std::uint32_t>(ResourceMeterPrincipalSetState::Indeterminate) ||
            (set.omittedPrincipals > 0U && set.state != ResourceMeterPrincipalSetState::Bounded)) {
            error = "RIVET resource-meter principal set is inconsistent";
            return false;
        }
        std::set<std::pair<int, std::uint64_t>> identities;
        for (const auto& principal : set.principals) {
            if (principal.pid <= 0 || principal.startTimeTicks == 0U || principal.uid < 0 ||
                !identities.emplace(principal.pid, principal.startTimeTicks).second) {
                error = "RIVET resource-meter principal identity is inconsistent";
                return false;
            }
        }
        if (set.state == ResourceMeterPrincipalSetState::Exact &&
            (set.principals.empty() || set.omittedPrincipals != 0U || set.unresolvedMembers != 0U)) {
            error = "exact RIVET resource-meter principal set is incomplete";
            return false;
        }
        if (set.state == ResourceMeterPrincipalSetState::NoLivePrincipals &&
            (!set.principals.empty() || set.omittedPrincipals != 0U || set.unresolvedMembers != 0U)) {
            error = "empty RIVET resource-meter principal set is inconsistent";
            return false;
        }
    }

    std::set<std::string> ids;
    for (const auto& record : inventory.records) {
        if (record.id.empty() || record.family.empty() || record.domain.empty() ||
            record.source.empty() || record.reason.empty()) {
            error = "RIVET resource-meter record has an empty required field";
            return false;
        }
        if (!ids.insert(record.id).second) {
            error = "RIVET resource-meter record identity is duplicated";
            return false;
        }
        if (record.values.size() > 64U || record.deltas.size() > 64U) {
            error = "RIVET resource-meter record exceeds value/delta bound";
            return false;
        }
        std::set<std::string> deltaKeys;
        for (const auto& delta : record.deltas) {
            if (delta.key.empty() || record.values.find(delta.key) == record.values.end() ||
                !deltaKeys.insert(delta.key).second || delta.currentValue != record.values.at(delta.key) ||
                static_cast<std::uint32_t>(delta.state) > static_cast<std::uint32_t>(ResourceMeterDeltaState::NotComparable)) {
                error = "RIVET resource-meter delta value is inconsistent";
                return false;
            }
        }
        if (!record.principalSetId.empty() &&
            principalSetIds.find(record.principalSetId) == principalSetIds.end()) {
            error = "RIVET resource-meter record references an unknown principal set";
            return false;
        }
        const auto rawBindingState = static_cast<std::uint32_t>(record.scopeDeltaBindingState);
        if (rawBindingState > static_cast<std::uint32_t>(ResourceMeterScopeDeltaBindingState::NotComparable) ||
            record.scopeDeltaBindingReason.empty()) {
            error = "RIVET resource-meter scope-delta binding is inconsistent";
            return false;
        }
        if (record.scopeDeltaBindingState == ResourceMeterScopeDeltaBindingState::StableExact &&
            (record.principalSetId.empty() ||
             record.scopeDeltaBindingPrincipalSetId != record.principalSetId ||
             record.previousPrincipalCount == 0U ||
             record.currentPrincipalCount == 0U)) {
            error = "stable-exact RIVET scope-delta binding is incomplete";
            return false;
        }
        if (record.scopeDeltaBindingState != ResourceMeterScopeDeltaBindingState::StableExact &&
            !record.scopeDeltaBindingPrincipalSetId.empty()) {
            error = "non-stable RIVET scope-delta binding carries an exact set reference";
            return false;
        }
        if (record.scopeDeltaBindingState == ResourceMeterScopeDeltaBindingState::NotApplicable &&
            (!record.principalSetId.empty() || record.previousPrincipalCount != 0U ||
             record.currentPrincipalCount != 0U)) {
            error = "non-cgroup RIVET scope-delta binding carries cgroup attribution metadata";
            return false;
        }
        if (record.scopeDeltaBindingState == ResourceMeterScopeDeltaBindingState::NoLiveAtBothEnds &&
            (record.previousPrincipalCount != 0U || record.currentPrincipalCount != 0U)) {
            error = "no-live RIVET scope-delta binding carries live principal counts";
            return false;
        }
        const auto rawState = static_cast<std::uint32_t>(record.state);
        if (rawState > static_cast<std::uint32_t>(ResourceMeterCoverageState::Indeterminate)) {
            error = "RIVET resource-meter record has invalid coverage state";
            return false;
        }
        if (record.state == ResourceMeterCoverageState::Observed && record.values.empty()) {
            error = "observed RIVET resource-meter record has no sampled values";
            return false;
        }
    }
    const bool expectedComplete = inventory.omittedRecords == 0U &&
        !hasState(inventory, ResourceMeterCoverageState::Bounded) &&
        !hasState(inventory, ResourceMeterCoverageState::Indeterminate);
    if (inventory.assessmentComplete != expectedComplete) {
        error = "RIVET resource-meter assessment-complete flag is inconsistent";
        return false;
    }
    const bool expectedAttributionComplete = inventory.omittedPrincipalSets == 0U &&
        std::none_of(inventory.principalSets.begin(), inventory.principalSets.end(),
                     [](const ResourceMeterPrincipalSet& set) {
                         return set.state == ResourceMeterPrincipalSetState::Inaccessible ||
                                set.state == ResourceMeterPrincipalSetState::Unsupported ||
                                set.state == ResourceMeterPrincipalSetState::Bounded ||
                                set.state == ResourceMeterPrincipalSetState::Indeterminate;
                     });
    if (inventory.attributionAssessmentComplete != expectedAttributionComplete) {
        error = "RIVET resource-meter attribution-complete flag is inconsistent";
        return false;
    }
    return true;
}

ResourceMeterInventory collectResourceMeterInventory(
    const std::map<int, ProcessInfo>& processes,
    const ResourceMeterLimits& limits,
    const ResourceMeterRoots& roots) {
    ResourceMeterInventory inventory;
    inventory.sampledUnixMs = unixMillisecondsNow();

    std::set<std::string> cgroups{"/"};
    for (const auto& [pid, process] : processes) {
        (void)pid;
        if (safeCgroupPath(process.cgroup)) cgroups.insert(process.cgroup);
    }
    inventory.cgroupsConsidered = cgroups.size();
    std::size_t cgroupIndex = 0U;
    for (const auto& cgroup : cgroups) {
        if (cgroupIndex++ >= limits.maximumCgroups) {
            inventory.omittedRecords += 6U;
            ++inventory.omittedPrincipalSets;
            continue;
        }
        ++inventory.cgroupsSampled;
        std::string principalSetId;
        if (inventory.principalSets.size() < limits.maximumPrincipalSets) {
            auto principalSet = collectCgroupPrincipalSet(cgroup, processes, limits, roots);
            principalSetId = principalSet.id;
            inventory.principalSets.push_back(std::move(principalSet));
        } else {
            ++inventory.omittedPrincipalSets;
        }
        auto addCgroupRecord = [&](ResourceMeterRecord record) {
            record.principalSetId = principalSetId;
            addRecord(inventory, std::move(record), limits);
        };
        addCgroupRecord(cgroupCpuRecord(cgroup, roots, limits));
        addCgroupRecord(cgroupIoRecord(cgroup, roots, limits));
        addCgroupRecord(cgroupMemoryRecord(cgroup, roots, limits));
        for (const char* domain : {"cpu", "memory", "io"}) {
            const std::string path = cgroupDirectory(roots.cgroupRoot, cgroup) + "/" + domain + ".pressure";
            addCgroupRecord(psiRecord("psi.cgroup:" + cgroup + ":" + domain,
                                      domain, path, limits));
        }
    }

    for (const char* domain : {"cpu", "memory", "io"}) {
        addRecord(inventory, psiRecord(std::string("psi.system:") + domain, domain,
                                       roots.procRoot + "/pressure/" + domain, limits), limits);
    }

    addRecord(inventory, taskstatsRecord(), limits);

    std::uint64_t interfaceOmitted = 0U;
    auto networkRecords = rtnetlinkRecords(limits, inventory.interfacesConsidered,
                                           inventory.interfacesSampled, interfaceOmitted);
    inventory.omittedRecords += interfaceOmitted;
    for (auto& record : networkRecords) addRecord(inventory, std::move(record), limits);

    const auto devices = directoryEntries(roots.blockClassRoot);
    inventory.blockDevicesConsidered = devices.size();
    std::size_t deviceIndex = 0U;
    for (const auto& device : devices) {
        if (deviceIndex++ >= limits.maximumBlockDevices) {
            ++inventory.omittedRecords;
            continue;
        }
        auto record = blockRecord(device, roots, limits);
        if (record.state == ResourceMeterCoverageState::Observed) ++inventory.blockDevicesSampled;
        addRecord(inventory, std::move(record), limits);
    }
    if (devices.empty()) {
        ResourceMeterRecord record;
        record.id = "block:inventory";
        record.family = "block-stats";
        record.domain = "block";
        record.source = roots.blockClassRoot;
        std::string reason;
        record.state = stateForOpenFailure(roots.blockClassRoot, reason);
        record.reason = reason.empty() ? "no block-device entries were enumerated" : reason;
        addRecord(inventory, std::move(record), limits);
    }

    if (inventory.cgroupsConsidered > inventory.cgroupsSampled) {
        ResourceMeterRecord record;
        record.id = "cgroup:bound";
        record.family = "cgroup-v2-cpu";
        record.domain = "coverage";
        record.source = roots.cgroupRoot;
        record.state = ResourceMeterCoverageState::Bounded;
        record.reason = "additional process-referenced cgroups were omitted by the configured cgroup bound";
        record.values["cgroups_omitted"] = inventory.cgroupsConsidered - inventory.cgroupsSampled;
        addRecord(inventory, std::move(record), limits);
    }
    if (inventory.interfacesConsidered > inventory.interfacesSampled + interfaceOmitted) {
        // At least one interface was enumerated without a usable stats payload; its record is indeterminate.
    }
    if (interfaceOmitted > 0U) {
        ResourceMeterRecord record;
        record.id = "rtnetlink:bound";
        record.family = "rtnetlink";
        record.domain = "coverage";
        record.source = "NETLINK_ROUTE:RTM_GETLINK";
        record.state = ResourceMeterCoverageState::Bounded;
        record.reason = "additional rtnetlink interfaces were omitted by the configured interface bound";
        record.values["interfaces_omitted"] = interfaceOmitted;
        addRecord(inventory, std::move(record), limits);
    }
    if (inventory.blockDevicesConsidered > static_cast<std::uint64_t>(limits.maximumBlockDevices)) {
        ResourceMeterRecord record;
        record.id = "block:bound";
        record.family = "block-stats";
        record.domain = "coverage";
        record.source = roots.blockClassRoot;
        record.state = ResourceMeterCoverageState::Bounded;
        record.reason = "additional block devices were omitted by the configured block-device bound";
        record.values["devices_omitted"] = inventory.blockDevicesConsidered - limits.maximumBlockDevices;
        addRecord(inventory, std::move(record), limits);
    }

    for (auto& record : inventory.records) {
        record.scopeDeltaBindingPrincipalSetId.clear();
        record.previousPrincipalCount = 0U;
        record.currentPrincipalCount = 0U;
        if (record.principalSetId.empty()) {
            record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NotApplicable;
            record.scopeDeltaBindingReason =
                "meter is not scoped to a cgroup principal-set witness";
        } else {
            record.scopeDeltaBindingState = ResourceMeterScopeDeltaBindingState::NotComparable;
            record.scopeDeltaBindingReason =
                "no previous bounded sample is available for stable accounting-scope delta binding";
        }
    }

    inventory.assessmentComplete = inventory.omittedRecords == 0U &&
        !hasState(inventory, ResourceMeterCoverageState::Bounded) &&
        !hasState(inventory, ResourceMeterCoverageState::Indeterminate);
    inventory.attributionAssessmentComplete = inventory.omittedPrincipalSets == 0U &&
        std::none_of(inventory.principalSets.begin(), inventory.principalSets.end(),
                     [](const ResourceMeterPrincipalSet& set) {
                         return set.state == ResourceMeterPrincipalSetState::Inaccessible ||
                                set.state == ResourceMeterPrincipalSetState::Unsupported ||
                                set.state == ResourceMeterPrincipalSetState::Bounded ||
                                set.state == ResourceMeterPrincipalSetState::Indeterminate;
                     });
    return inventory;
}

} // namespace rescue
