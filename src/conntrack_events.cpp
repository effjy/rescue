#include "rescue/conntrack_events.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <sstream>
#include <string>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace rescue {
namespace {

constexpr std::size_t align4(std::size_t value) {
    return (value + 3U) & ~std::size_t{3U};
}

struct TupleData {
    int family{AF_UNSPEC};
    std::uint8_t protocol{0};
    std::uint16_t sourcePort{0};
    std::uint16_t destinationPort{0};
    unsigned char source[16]{};
    unsigned char destination[16]{};
    bool hasSource{false};
    bool hasDestination{false};
};

template <typename Callback>
bool eachAttribute(const unsigned char* data, std::size_t size,
                   const Callback& callback, std::string& error) {
    std::size_t offset = 0;
    while (offset < size) {
        if (size - offset < sizeof(nlattr)) {
            error = "truncated conntrack attribute header";
            return false;
        }
        const auto* attribute = reinterpret_cast<const nlattr*>(data + offset);
        const std::size_t length = attribute->nla_len;
        if (length < sizeof(nlattr) || length > size - offset) {
            error = "invalid conntrack attribute length";
            return false;
        }
        const std::uint16_t type = static_cast<std::uint16_t>(attribute->nla_type & NLA_TYPE_MASK);
        const auto* payload = data + offset + sizeof(nlattr);
        const std::size_t payloadSize = length - sizeof(nlattr);
        if (!callback(type, payload, payloadSize)) return false;
        const std::size_t advanced = align4(length);
        if (advanced > size - offset) {
            if (length == size - offset) return true;
            error = "invalid conntrack attribute alignment";
            return false;
        }
        offset += advanced;
    }
    return true;
}

bool parseIp(const unsigned char* data, std::size_t size, TupleData& tuple,
             std::string& error) {
    return eachAttribute(data, size,
        [&](std::uint16_t type, const unsigned char* payload, std::size_t payloadSize) {
            if (type == CTA_IP_V4_SRC && payloadSize == 4U) {
                std::memcpy(tuple.source, payload, 4U);
                tuple.hasSource = true;
            } else if (type == CTA_IP_V4_DST && payloadSize == 4U) {
                std::memcpy(tuple.destination, payload, 4U);
                tuple.hasDestination = true;
            } else if (type == CTA_IP_V6_SRC && payloadSize == 16U) {
                std::memcpy(tuple.source, payload, 16U);
                tuple.hasSource = true;
            } else if (type == CTA_IP_V6_DST && payloadSize == 16U) {
                std::memcpy(tuple.destination, payload, 16U);
                tuple.hasDestination = true;
            }
            return true;
        }, error);
}

bool parseProtocol(const unsigned char* data, std::size_t size, TupleData& tuple,
                   std::string& error) {
    return eachAttribute(data, size,
        [&](std::uint16_t type, const unsigned char* payload, std::size_t payloadSize) {
            if (type == CTA_PROTO_NUM && payloadSize == 1U) {
                tuple.protocol = payload[0];
            } else if (type == CTA_PROTO_SRC_PORT && payloadSize == 2U) {
                std::uint16_t port = 0;
                std::memcpy(&port, payload, sizeof(port));
                tuple.sourcePort = ntohs(port);
            } else if (type == CTA_PROTO_DST_PORT && payloadSize == 2U) {
                std::uint16_t port = 0;
                std::memcpy(&port, payload, sizeof(port));
                tuple.destinationPort = ntohs(port);
            }
            return true;
        }, error);
}

bool parseTuple(const unsigned char* data, std::size_t size, int family,
                TupleData& tuple, std::string& error) {
    tuple.family = family;
    return eachAttribute(data, size,
        [&](std::uint16_t type, const unsigned char* payload, std::size_t payloadSize) {
            if (type == CTA_TUPLE_IP) return parseIp(payload, payloadSize, tuple, error);
            if (type == CTA_TUPLE_PROTO) return parseProtocol(payload, payloadSize, tuple, error);
            return true;
        }, error);
}

std::string endpoint(const unsigned char* address, int family, std::uint16_t port) {
    char buffer[INET6_ADDRSTRLEN]{};
    if (::inet_ntop(family, address, buffer, sizeof(buffer)) == nullptr) return {};
    std::ostringstream output;
    if (family == AF_INET6) output << '[' << buffer << "]:" << port;
    else output << buffer << ':' << port;
    return output.str();
}

bool parseMessage(const nlmsghdr& header, const unsigned char* payload,
                  std::size_t payloadSize, std::vector<ConntrackFlowEvent>& events,
                  std::string& error) {
    if (header.nlmsg_type == NLMSG_NOOP || header.nlmsg_type == NLMSG_DONE) return true;
    if (header.nlmsg_type == NLMSG_ERROR) {
        if (payloadSize < sizeof(nlmsgerr)) {
            error = "truncated conntrack netlink error";
            return false;
        }
        nlmsgerr netlinkError{};
        std::memcpy(&netlinkError, payload, sizeof(netlinkError));
        if (netlinkError.error != 0) {
            error = "conntrack netlink error " + std::to_string(-netlinkError.error);
            return false;
        }
        return true;
    }
    if (NFNL_SUBSYS_ID(header.nlmsg_type) != NFNL_SUBSYS_CTNETLINK) return true;
    const std::uint16_t messageType = NFNL_MSG_TYPE(header.nlmsg_type);
    if (messageType != IPCTNL_MSG_CT_NEW && messageType != IPCTNL_MSG_CT_DELETE) return true;
    if (payloadSize < sizeof(nfgenmsg)) {
        error = "truncated conntrack nfgenmsg";
        return false;
    }
    nfgenmsg generation{};
    std::memcpy(&generation, payload, sizeof(generation));
    const int family = generation.nfgen_family;
    if (family != AF_INET && family != AF_INET6) return true;
    TupleData tuple;
    bool tupleFound = false;
    const auto* attributes = payload + sizeof(nfgenmsg);
    const std::size_t attributeBytes = payloadSize - sizeof(nfgenmsg);
    if (!eachAttribute(attributes, attributeBytes,
        [&](std::uint16_t type, const unsigned char* attributePayload,
            std::size_t attributeSize) {
            if (type != CTA_TUPLE_ORIG) return true;
            tupleFound = true;
            return parseTuple(attributePayload, attributeSize, family, tuple, error);
        }, error)) return false;
    if (!tupleFound || !tuple.hasSource || !tuple.hasDestination ||
        (tuple.protocol != IPPROTO_TCP && tuple.protocol != IPPROTO_UDP)) return true;
    ConntrackFlowEvent event;
    event.opened = messageType == IPCTNL_MSG_CT_NEW;
    event.protocol = tuple.protocol == IPPROTO_TCP ? "tcp" : "udp";
    event.protocol += family == AF_INET6 ? "6" : "4";
    event.sourceEndpoint = endpoint(tuple.source, family, tuple.sourcePort);
    event.destinationEndpoint = endpoint(tuple.destination, family, tuple.destinationPort);
    event.netlinkSequence = header.nlmsg_seq;
    if (event.sourceEndpoint.empty() || event.destinationEndpoint.empty()) return true;
    events.push_back(std::move(event));
    return true;
}

} // namespace

bool parseConntrackDatagram(const unsigned char* data, std::size_t size,
                            std::vector<ConntrackFlowEvent>& events,
                            std::string& error) {
    if (data == nullptr && size != 0U) {
        error = "null conntrack datagram";
        return false;
    }
    std::size_t offset = 0;
    while (offset < size) {
        if (size - offset < sizeof(nlmsghdr)) {
            error = "truncated conntrack netlink header";
            return false;
        }
        nlmsghdr header{};
        std::memcpy(&header, data + offset, sizeof(header));
        const std::size_t length = header.nlmsg_len;
        if (length < sizeof(nlmsghdr) || length > size - offset) {
            error = "invalid conntrack netlink message length";
            return false;
        }
        const auto* payload = data + offset + sizeof(nlmsghdr);
        const std::size_t payloadSize = length - sizeof(nlmsghdr);
        if (!parseMessage(header, payload, payloadSize, events, error)) return false;
        const std::size_t advanced = align4(length);
        if (advanced > size - offset) {
            if (length == size - offset) return true;
            error = "invalid conntrack netlink message alignment";
            return false;
        }
        offset += advanced;
    }
    return true;
}

ConntrackEventSource::~ConntrackEventSource() {
    if (descriptor_ >= 0) ::close(descriptor_);
}

bool ConntrackEventSource::start(std::string& error) {
    if (descriptor_ >= 0) return true;
    descriptor_ = ::socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                           NETLINK_NETFILTER);
    if (descriptor_ < 0) {
        error = std::string("NETLINK_NETFILTER socket failed: ") + std::strerror(errno);
        return false;
    }
    int receiveBytes = 4 * 1024 * 1024;
    (void)::setsockopt(descriptor_, SOL_SOCKET, SO_RCVBUF, &receiveBytes,
                       static_cast<socklen_t>(sizeof(receiveBytes)));
    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    address.nl_pid = 0;
    address.nl_groups =
        (1U << static_cast<unsigned int>(NFNLGRP_CONNTRACK_NEW - 1)) |
        (1U << static_cast<unsigned int>(NFNLGRP_CONNTRACK_DESTROY - 1));
    if (::bind(descriptor_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        error = std::string("conntrack multicast bind failed: ") + std::strerror(errno);
        ::close(descriptor_);
        descriptor_ = -1;
        return false;
    }
    return true;
}

void ConntrackEventSource::drain(std::vector<ConntrackFlowEvent>& events,
                                 std::uint64_t& overrunEvents,
                                 std::string& lastError) {
    if (descriptor_ < 0) return;
    std::vector<unsigned char> buffer(1024U * 1024U);
    for (;;) {
        const ssize_t count = ::recv(descriptor_, buffer.data(), buffer.size(), MSG_DONTWAIT);
        if (count < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) {
                ++overrunEvents;
                lastError = "conntrack netlink receive overrun";
                continue;
            }
            lastError = std::string("conntrack receive failed: ") + std::strerror(errno);
            return;
        }
        if (count == 0) return;
        std::string parseError;
        if (!parseConntrackDatagram(buffer.data(), static_cast<std::size_t>(count),
                                    events, parseError)) {
            ++overrunEvents;
            lastError = parseError;
        }
    }
}

} // namespace rescue
