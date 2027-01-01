#include "rescue/network_events.hpp"

#include <arpa/inet.h>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <string>
#include <vector>

namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}

std::size_t align4(std::size_t value) { return (value + 3U) & ~std::size_t{3U}; }

void appendAttribute(std::vector<unsigned char>& output, std::uint16_t type,
                     const void* payload, std::size_t payloadBytes) {
    const std::size_t length = sizeof(nlattr) + payloadBytes;
    const std::size_t start = output.size();
    output.resize(start + align4(length), 0U);
    auto* attribute = reinterpret_cast<nlattr*>(output.data() + start);
    attribute->nla_len = static_cast<std::uint16_t>(length);
    attribute->nla_type = type;
    if (payloadBytes != 0U) {
        std::memcpy(output.data() + start + sizeof(nlattr), payload, payloadBytes);
    }
}

std::vector<unsigned char> nestedAttribute(std::uint16_t type,
                                           const std::vector<unsigned char>& payload) {
    std::vector<unsigned char> output;
    appendAttribute(output, static_cast<std::uint16_t>(type | NLA_F_NESTED),
                    payload.data(), payload.size());
    return output;
}

std::vector<unsigned char> conntrackFixture(bool opened) {
    std::vector<unsigned char> ip;
    in_addr source{};
    in_addr destination{};
    require(::inet_pton(AF_INET, "192.0.2.10", &source) == 1, "fixture source parses");
    require(::inet_pton(AF_INET, "198.51.100.20", &destination) == 1,
            "fixture destination parses");
    appendAttribute(ip, CTA_IP_V4_SRC, &source, sizeof(source));
    appendAttribute(ip, CTA_IP_V4_DST, &destination, sizeof(destination));

    std::vector<unsigned char> protocol;
    const std::uint8_t tcp = IPPROTO_TCP;
    const std::uint16_t sourcePort = htons(45678U);
    const std::uint16_t destinationPort = htons(443U);
    appendAttribute(protocol, CTA_PROTO_NUM, &tcp, sizeof(tcp));
    appendAttribute(protocol, CTA_PROTO_SRC_PORT, &sourcePort, sizeof(sourcePort));
    appendAttribute(protocol, CTA_PROTO_DST_PORT, &destinationPort, sizeof(destinationPort));

    std::vector<unsigned char> tuplePayload;
    const auto ipNested = nestedAttribute(CTA_TUPLE_IP, ip);
    const auto protocolNested = nestedAttribute(CTA_TUPLE_PROTO, protocol);
    tuplePayload.insert(tuplePayload.end(), ipNested.begin(), ipNested.end());
    tuplePayload.insert(tuplePayload.end(), protocolNested.begin(), protocolNested.end());
    const auto tuple = nestedAttribute(CTA_TUPLE_ORIG, tuplePayload);

    const std::size_t messageLength = sizeof(nlmsghdr) + sizeof(nfgenmsg) + tuple.size();
    std::vector<unsigned char> message(align4(messageLength), 0U);
    auto* header = reinterpret_cast<nlmsghdr*>(message.data());
    header->nlmsg_len = static_cast<std::uint32_t>(messageLength);
    header->nlmsg_type = static_cast<std::uint16_t>(
        (NFNL_SUBSYS_CTNETLINK << 8U) |
        (opened ? IPCTNL_MSG_CT_NEW : IPCTNL_MSG_CT_DELETE));
    header->nlmsg_flags = opened ? NLM_F_CREATE : 0U;
    header->nlmsg_seq = 77U;
    auto* generation = reinterpret_cast<nfgenmsg*>(message.data() + sizeof(nlmsghdr));
    generation->nfgen_family = AF_INET;
    generation->version = NFNETLINK_V0;
    generation->res_id = 0;
    std::memcpy(message.data() + sizeof(nlmsghdr) + sizeof(nfgenmsg),
                tuple.data(), tuple.size());
    return message;
}

rescue::NetworkEventRecord event(std::uint64_t sequence, int pid) {
    rescue::NetworkEventRecord record;
    record.sequence = sequence;
    record.receivedUnixMilliseconds = 1234;
    record.kind = rescue::NetworkEventKind::ListenerOpened;
    record.origin = "proc-net-delta";
    record.socket.protocol = "tcp4";
    record.socket.localEndpoint = "127.0.0.1:4444";
    record.socket.remoteEndpoint = "0.0.0.0:0";
    record.socket.state = "LISTEN";
    record.socket.inode = 77;
    record.socket.listening = true;
    rescue::SocketOwner owner;
    owner.pid = pid;
    owner.startTimeTicks = 10000U + static_cast<std::uint64_t>(pid);
    owner.uid = 1000;
    owner.processName = "fixture";
    owner.executable = "/tmp/fixture";
    record.socket.owners.push_back(owner);
    return record;
}
}

int main() {
    rescue::NetworkEventRing ring(2U);
    ring.push(event(1U, 101));
    ring.push(event(2U, 102));
    ring.push(event(3U, 103));
    rescue::NetworkEventBatch health;
    health.backend = "fixture";
    health.kernelAvailable = true;
    health.kernelSubscribed = true;
    health.kernelEvents = 8U;
    health.fallbackEvents = 3U;
    const auto batch = ring.batchAfter(0U, 10U, health);
    require(batch.events.size() == 2U, "ring capacity must be enforced");
    require(batch.events.front().sequence == 2U, "oldest event must be overwritten");
    require(batch.ringEvictions == 1U, "retention eviction counter must be reported");
    require(batch.droppedEvents == 0U, "retention eviction alone is not network loss");

    std::string error;
    const std::string encoded = rescue::encodeNetworkEventBatch(batch, 1024U * 1024U, error);
    require(!encoded.empty(), "network batch encoding must succeed");
    rescue::NetworkEventBatch decoded;
    require(rescue::decodeNetworkEventBatch(encoded, decoded, 1024U * 1024U, error),
            "network batch decoding must succeed");
    require(decoded.schemaVersion == 4U && decoded.kernelSubscribed &&
                decoded.kernelEvents == 8U && decoded.fallbackEvents == 3U &&
                decoded.ringEvictions == 1U && decoded.droppedEvents == 0U,
            "network backend health must round-trip");
    require(decoded.events.size() == 2U && decoded.events.back().socket.owners.front().pid == 103 &&
                decoded.events.back().socket.owners.front().startTimeTicks == 10103U,
            "network event ownership must round-trip");

    auto missingExactIdentity = batch;
    missingExactIdentity.events.front().socket.owners.front().startTimeTicks = 0U;
    error.clear();
    const std::string encodedMissingIdentity =
        rescue::encodeNetworkEventBatch(missingExactIdentity, 1024U * 1024U, error);
    require(!encodedMissingIdentity.empty(),
            "network batch with malformed owner identity can be encoded for decoder regression");
    rescue::NetworkEventBatch rejectedMissingIdentity;
    error.clear();
    require(!rescue::decodeNetworkEventBatch(encodedMissingIdentity, rejectedMissingIdentity,
                                              1024U * 1024U, error),
            "network-event v4 decoder must reject owner without exact start-time identity");

    const auto datagram = conntrackFixture(true);
    std::vector<rescue::ConntrackFlowEvent> flows;
    error.clear();
    require(rescue::parseConntrackDatagram(datagram.data(), datagram.size(), flows, error),
            "synthetic conntrack datagram must parse");
    require(flows.size() == 1U && flows.front().opened && flows.front().protocol == "tcp4",
            "conntrack event kind and protocol must decode");
    require(flows.front().sourceEndpoint == "192.0.2.10:45678" &&
                flows.front().destinationEndpoint == "198.51.100.20:443" &&
                flows.front().netlinkSequence == 77U,
            "conntrack tuple and sequence must decode");
    auto malformed = datagram;
    reinterpret_cast<nlmsghdr*>(malformed.data())->nlmsg_len = 0xffffffffU;
    flows.clear();
    error.clear();
    require(!rescue::parseConntrackDatagram(malformed.data(), malformed.size(), flows, error),
            "oversized conntrack message must be rejected");

    std::uint64_t after = 0;
    std::uint32_t maximum = 0;
    const std::string request = rescue::encodeNetworkEventRequest(44U, 512U);
    require(rescue::decodeNetworkEventRequest(request, after, maximum, error),
            "network request must decode");
    require(after == 44U && maximum == 512U, "network request values must round-trip");
    std::cout << "Network event and conntrack tests passed.\n";
    return 0;
}
