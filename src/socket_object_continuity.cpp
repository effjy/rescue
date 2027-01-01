#include "rescue/socket_object_continuity.hpp"

#include "rescue/util.hpp"

#include <arpa/inet.h>
#include <linux/inet_diag.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <tuple>
#include <utility>
#include <vector>

namespace rescue {
namespace {

struct QuerySpec {
    int family;
    int protocol;
    const char* label;
};

std::string errnoText(const std::string& prefix) {
    return prefix + ": " + std::strerror(errno);
}

std::string endpointFromDiag(const inet_diag_sockid& id, int family, bool source) {
    char address[INET6_ADDRSTRLEN]{};
    const void* bytes = source ? static_cast<const void*>(id.idiag_src)
                               : static_cast<const void*>(id.idiag_dst);
    const int af = family == AF_INET6 ? AF_INET6 : AF_INET;
    if (::inet_ntop(af, bytes, address, sizeof(address)) == nullptr) return {};
    const std::uint16_t port = ntohs(source ? id.idiag_sport : id.idiag_dport);
    if (family == AF_INET6) {
        return "[" + std::string(address) + "]:" + std::to_string(port);
    }
    return std::string(address) + ":" + std::to_string(port);
}

bool cookieAvailable(const inet_diag_sockid& id, std::uint64_t& cookie) {
    if (id.idiag_cookie[0] == INET_DIAG_NOCOOKIE &&
        id.idiag_cookie[1] == INET_DIAG_NOCOOKIE) {
        return false;
    }
    cookie = static_cast<std::uint64_t>(id.idiag_cookie[0]) |
             (static_cast<std::uint64_t>(id.idiag_cookie[1]) << 32U);
    return cookie != 0U;
}

bool appendDiagMessage(const inet_diag_msg& message,
                       const QuerySpec& spec,
                       SocketDiagCookieSnapshot& result,
                       const SocketDiagCookieLimits& limits) {
    if (result.records.size() >= limits.maximumRecords) {
        ++result.boundedOmitted;
        return true;
    }

    SocketDiagCookieRecord record;
    record.protocol = spec.label;
    record.localEndpoint = endpointFromDiag(message.id, spec.family, true);
    record.remoteEndpoint = endpointFromDiag(message.id, spec.family, false);
    record.inode = message.idiag_inode;
    record.cookieAvailable = cookieAvailable(message.id, record.cookie);
    if (record.localEndpoint.empty() || record.remoteEndpoint.empty()) {
        result.failureReasons.push_back(std::string(spec.label) +
            ": inet_diag endpoint decoding failed");
        return false;
    }
    result.records.push_back(std::move(record));
    return true;
}

bool runDiagQuery(int fd, std::uint32_t sequence, const QuerySpec& spec,
                  SocketDiagCookieSnapshot& result,
                  const SocketDiagCookieLimits& limits) {
    struct Request {
        nlmsghdr header;
        inet_diag_req_v2 request;
    } request{};
    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(inet_diag_req_v2));
    request.header.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    request.header.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    request.header.nlmsg_seq = sequence;
    request.request.sdiag_family = static_cast<__u8>(spec.family);
    request.request.sdiag_protocol = static_cast<__u8>(spec.protocol);
    request.request.idiag_ext = 0U;
    request.request.pad = 0U;
    request.request.idiag_states = 0x3fffU;

    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(fd, &request, request.header.nlmsg_len, 0,
                 reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel)) < 0) {
        result.failureReasons.push_back(errnoText(std::string(spec.label) +
            ": sock_diag send failed"));
        return false;
    }

    std::vector<char> buffer(1024U * 1024U);
    for (;;) {
        iovec vector{};
        vector.iov_base = buffer.data();
        vector.iov_len = buffer.size();
        sockaddr_nl sender{};
        msghdr messageHeader{};
        messageHeader.msg_name = &sender;
        messageHeader.msg_namelen = sizeof(sender);
        messageHeader.msg_iov = &vector;
        messageHeader.msg_iovlen = 1U;
        const ssize_t received = ::recvmsg(fd, &messageHeader, 0);
        if (received < 0) {
            result.failureReasons.push_back(errnoText(std::string(spec.label) +
                ": sock_diag receive failed"));
            return false;
        }
        if (received == 0) {
            result.failureReasons.push_back(std::string(spec.label) +
                ": sock_diag receive returned EOF");
            return false;
        }
        if ((messageHeader.msg_flags & MSG_TRUNC) != 0) {
            result.failureReasons.push_back(std::string(spec.label) +
                ": sock_diag response was truncated");
            return false;
        }
        if (sender.nl_family != AF_NETLINK || sender.nl_pid != 0U) {
            result.failureReasons.push_back(std::string(spec.label) +
                ": sock_diag response sender was not the kernel");
            return false;
        }

        // NLMSG_NEXT subtracts the aligned size, which may exceed the final
        // unpadded length. Keep that remainder signed until it is checked.
        int remaining = static_cast<int>(received);
        for (nlmsghdr* header = reinterpret_cast<nlmsghdr*>(buffer.data());
             remaining > 0 && NLMSG_OK(header, static_cast<unsigned int>(remaining));
             header = NLMSG_NEXT(header, remaining)) {
            if (header->nlmsg_seq != sequence) continue;
            if (header->nlmsg_type == NLMSG_DONE) {
                if ((header->nlmsg_flags & NLM_F_DUMP_INTR) != 0) {
                    result.failureReasons.push_back(std::string(spec.label) +
                        ": sock_diag dump was interrupted");
                    return false;
                }
                return true;
            }
            if (header->nlmsg_type == NLMSG_OVERRUN) {
                result.failureReasons.push_back(std::string(spec.label) +
                    ": sock_diag reported netlink overrun");
                return false;
            }
            if (header->nlmsg_type == NLMSG_ERROR) {
                if (header->nlmsg_len < NLMSG_LENGTH(sizeof(nlmsgerr))) {
                    result.failureReasons.push_back(std::string(spec.label) +
                        ": short sock_diag NLMSG_ERROR");
                    return false;
                }
                const auto* error = reinterpret_cast<const nlmsgerr*>(NLMSG_DATA(header));
                if (error->error == 0) continue;
                result.failureReasons.push_back(std::string(spec.label) +
                    ": sock_diag kernel error " + std::to_string(-error->error));
                return false;
            }
            if (header->nlmsg_type != SOCK_DIAG_BY_FAMILY) continue;
            if (header->nlmsg_len < NLMSG_LENGTH(sizeof(inet_diag_msg))) {
                result.failureReasons.push_back(std::string(spec.label) +
                    ": short inet_diag response");
                return false;
            }
            const auto* message = reinterpret_cast<const inet_diag_msg*>(NLMSG_DATA(header));
            if (!appendDiagMessage(*message, spec, result, limits)) return false;
        }
        if (remaining != 0) {
            result.failureReasons.push_back(std::string(spec.label) +
                ": malformed netlink response framing");
            return false;
        }
    }
}

std::string relationSnapshotKey(const NetworkSocket& socket) {
    return canonicalFrame({socket.protocol, socket.localEndpoint, socket.remoteEndpoint,
                           std::to_string(socket.inode)});
}

using DiagMatchKey = std::tuple<std::string, std::uint64_t, std::string, std::string>;

DiagMatchKey matchKey(const std::string& protocol, std::uint64_t inode,
                      const std::string& local, const std::string& remote) {
    return std::make_tuple(protocol, inode, local, remote);
}

} // namespace

const char* socketObjectIdentityStateName(SocketObjectIdentityState state) {
    switch (state) {
        case SocketObjectIdentityState::Bound: return "bound";
        case SocketObjectIdentityState::Unavailable: return "unavailable";
        case SocketObjectIdentityState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* socketObjectTransitionName(SocketObjectTransition transition) {
    switch (transition) {
        case SocketObjectTransition::None: return "none";
        case SocketObjectTransition::TupleRebound: return "tuple-rebound";
        case SocketObjectTransition::ObjectTupleChanged: return "object-tuple-changed";
        case SocketObjectTransition::CoverageDegraded: return "coverage-degraded";
        case SocketObjectTransition::CoverageRestored: return "coverage-restored";
    }
    return "none";
}

SocketDiagCookieSnapshot observeSocketDiagCookies(const SocketDiagCookieLimits& limits) {
    SocketDiagCookieSnapshot result;
    const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) {
        result.failureReasons.push_back(errnoText("NETLINK_SOCK_DIAG socket creation failed"));
        return result;
    }
    result.backendAvailable = true;

    timeval timeout{};
    timeout.tv_sec = limits.receiveTimeoutMs / 1000;
    timeout.tv_usec = (limits.receiveTimeoutMs % 1000) * 1000;
    if (::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        result.failureReasons.push_back(errnoText("sock_diag receive-timeout setup failed"));
        ::close(fd);
        return result;
    }

    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof(local)) != 0) {
        result.failureReasons.push_back(errnoText("NETLINK_SOCK_DIAG bind failed"));
        ::close(fd);
        return result;
    }

    const std::array<QuerySpec, 4> queries{{
        {AF_INET, IPPROTO_TCP, "tcp4"},
        {AF_INET6, IPPROTO_TCP, "tcp6"},
        {AF_INET, IPPROTO_UDP, "udp4"},
        {AF_INET6, IPPROTO_UDP, "udp6"},
    }};

    std::uint32_t sequence = 1U;
    for (const auto& query : queries) {
        ++result.queriesAttempted;
        if (runDiagQuery(fd, sequence++, query, result, limits)) {
            ++result.queriesSucceeded;
        }
    }
    ::close(fd);

    result.recordsObserved = result.records.size();
    result.complete = result.backendAvailable &&
        result.queriesSucceeded == result.queriesAttempted &&
        result.boundedOmitted == 0U && result.failureReasons.empty();
    return result;
}

StableSocketObjectSnapshot buildStableSocketObjectContinuity(
    const SocketSnapshot& sockets,
    const SocketDiagCookieSnapshot& diag,
    const StableSocketObjectLimits& limits) {
    StableSocketObjectSnapshot result;
    result.backendAvailable = diag.backendAvailable;
    result.coverageComplete = diag.complete;
    result.socketsConsidered = sockets.records.size();
    result.diagQueriesAttempted = diag.queriesAttempted;
    result.diagQueriesSucceeded = diag.queriesSucceeded;
    result.diagRecordsObserved = diag.recordsObserved;
    result.diagBoundedOmitted = diag.boundedOmitted;
    result.failureReasons = diag.failureReasons;

    std::map<DiagMatchKey, std::vector<const SocketDiagCookieRecord*>> matches;
    for (const auto& record : diag.records) {
        matches[matchKey(record.protocol, record.inode,
                         record.localEndpoint, record.remoteEndpoint)].push_back(&record);
    }

    std::map<std::uint64_t, std::vector<std::string>> cookieRelations;
    for (const auto& socket : sockets.records) {
        if (!socket.listening && !socket.connected) continue;
        if (result.relationsEvaluated >= limits.maximumSockets) {
            ++result.boundedOmitted;
            result.coverageComplete = false;
            continue;
        }

        SocketObjectRelation relation;
        relation.key = relationSnapshotKey(socket);
        relation.tupleKey = stableSocketTupleKey(socket.protocol,
                                                 socket.localEndpoint,
                                                 socket.remoteEndpoint);
        relation.protocol = socket.protocol;
        relation.localEndpoint = socket.localEndpoint;
        relation.remoteEndpoint = socket.remoteEndpoint;
        relation.stateLabel = socket.state;
        relation.inode = socket.inode;
        relation.socketUid = socket.socketUid;
        relation.listening = socket.listening;
        relation.connected = socket.connected;

        if (!diag.backendAvailable) {
            relation.state = SocketObjectIdentityState::Unavailable;
            relation.reason = "NETLINK_SOCK_DIAG backend was unavailable";
        } else if (!diag.complete) {
            relation.state = SocketObjectIdentityState::Unavailable;
            relation.reason = "sock_diag coverage was incomplete; exact socket-object binding withheld";
        } else {
            const auto found = matches.find(matchKey(socket.protocol, socket.inode,
                                                     socket.localEndpoint,
                                                     socket.remoteEndpoint));
            if (found == matches.end() || found->second.empty()) {
                relation.state = SocketObjectIdentityState::Unavailable;
                relation.reason = "no contemporaneous sock_diag record matched the proc socket witness";
                result.coverageComplete = false;
            } else if (found->second.size() != 1U) {
                relation.state = SocketObjectIdentityState::Indeterminate;
                relation.reason = "multiple sock_diag records matched one proc socket witness";
                result.coverageComplete = false;
            } else if (!found->second.front()->cookieAvailable ||
                       found->second.front()->cookie == 0U) {
                relation.state = SocketObjectIdentityState::Unavailable;
                relation.reason = "matching sock_diag record did not expose a usable socket cookie";
                result.coverageComplete = false;
            } else {
                relation.state = SocketObjectIdentityState::Bound;
                relation.socketCookie = found->second.front()->cookie;
                relation.reason = "proc socket witness matched one contemporaneous kernel sock_diag cookie";
                cookieRelations[relation.socketCookie].push_back(relation.key);
            }
        }
        ++result.relationsEvaluated;
        result.relations.emplace(relation.key, std::move(relation));
    }

    for (const auto& [cookie, keys] : cookieRelations) {
        (void)cookie;
        if (keys.size() <= 1U) continue;
        result.cookieCollisions += keys.size();
        result.coverageComplete = false;
        for (const auto& key : keys) {
            auto found = result.relations.find(key);
            if (found == result.relations.end()) continue;
            found->second.state = SocketObjectIdentityState::Indeterminate;
            found->second.reason = "one sock_diag cookie was associated with multiple distinct current socket witnesses";
            found->second.socketCookie = 0U;
        }
    }

    for (const auto& [key, relation] : result.relations) {
        (void)key;
        switch (relation.state) {
            case SocketObjectIdentityState::Bound: ++result.bound; break;
            case SocketObjectIdentityState::Unavailable: ++result.unavailable; break;
            case SocketObjectIdentityState::Indeterminate: ++result.indeterminate; break;
        }
    }
    if (result.unavailable != 0U || result.indeterminate != 0U ||
        result.cookieCollisions != 0U || result.boundedOmitted != 0U) {
        result.coverageComplete = false;
    }
    return result;
}

std::string stableSocketTupleKey(const std::string& protocol,
                                 const std::string& localEndpoint,
                                 const std::string& remoteEndpoint) {
    return canonicalFrame({protocol, localEndpoint, remoteEndpoint});
}

std::string socketCookieHex(std::uint64_t cookie) {
    std::ostringstream output;
    output << std::hex << std::nouppercase << cookie;
    return output.str();
}

std::map<std::string, std::set<std::uint64_t>> boundSocketCookiesByTuple(
    const StableSocketObjectSnapshot& snapshot) {
    std::map<std::string, std::set<std::uint64_t>> result;
    for (const auto& [key, relation] : snapshot.relations) {
        (void)key;
        if (relation.state != SocketObjectIdentityState::Bound || relation.socketCookie == 0U) continue;
        result[relation.tupleKey].insert(relation.socketCookie);
    }
    return result;
}

std::map<std::uint64_t, std::string> boundSocketTupleByCookie(
    const StableSocketObjectSnapshot& snapshot) {
    std::map<std::uint64_t, std::string> result;
    for (const auto& [key, relation] : snapshot.relations) {
        (void)key;
        if (relation.state != SocketObjectIdentityState::Bound || relation.socketCookie == 0U) continue;
        result.emplace(relation.socketCookie, relation.tupleKey);
    }
    return result;
}

std::vector<SocketObjectTransitionRecord> detectStableSocketObjectTransitions(
    const std::map<std::string, std::set<std::uint64_t>>& previousTupleCookies,
    const std::map<std::uint64_t, std::string>& previousCookieTuples,
    const std::map<std::string, std::set<std::uint64_t>>& currentTupleCookies,
    const std::map<std::uint64_t, std::string>& currentCookieTuples) {
    std::vector<SocketObjectTransitionRecord> result;
    for (const auto& [tuple, currentCookies] : currentTupleCookies) {
        const auto previous = previousTupleCookies.find(tuple);
        if (previous == previousTupleCookies.end() || previous->second.empty() ||
            currentCookies.empty()) continue;
        bool overlap = false;
        for (const std::uint64_t cookie : currentCookies) {
            if (previous->second.find(cookie) != previous->second.end()) {
                overlap = true;
                break;
            }
        }
        if (overlap) continue;
        SocketObjectTransitionRecord record;
        record.transition = SocketObjectTransition::TupleRebound;
        record.tupleKey = tuple;
        record.previousObjectCount = previous->second.size();
        record.currentObjectCount = currentCookies.size();
        result.push_back(std::move(record));
    }
    for (const auto& [cookie, tuple] : currentCookieTuples) {
        const auto previous = previousCookieTuples.find(cookie);
        if (previous == previousCookieTuples.end() || previous->second == tuple) continue;
        SocketObjectTransitionRecord record;
        record.transition = SocketObjectTransition::ObjectTupleChanged;
        record.socketCookie = cookie;
        record.previousTupleKey = previous->second;
        record.currentTupleKey = tuple;
        result.push_back(std::move(record));
    }
    return result;
}

} // namespace rescue
