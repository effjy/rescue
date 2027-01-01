#pragma once

#include "rescue/conntrack_events.hpp"
#include "rescue/types.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

namespace rescue {

enum class NetworkEventKind : std::uint32_t {
    ListenerOpened = 1,
    ListenerClosed = 2,
    ConnectionOpened = 3,
    ConnectionClosed = 4
};

const char* networkEventKindName(NetworkEventKind kind);

struct NetworkEventRecord {
    std::uint32_t schemaVersion{4};
    std::uint64_t sequence{0};
    std::int64_t receivedUnixMilliseconds{0};
    NetworkEventKind kind{NetworkEventKind::ConnectionOpened};
    std::string origin{"proc-net-delta"};
    std::uint32_t kernelSequence{0};
    NetworkSocket socket;
};

struct NetworkEventBatch {
    std::uint32_t schemaVersion{4};
    std::string backend{"proc-net-delta"};
    bool available{true};
    bool subscribed{true};
    bool kernelAvailable{false};
    bool kernelSubscribed{false};
    bool fallbackActive{true};
    std::uint64_t firstAvailableSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t droppedEvents{0};
    std::uint64_t ringEvictions{0};
    std::uint64_t kernelEvents{0};
    std::uint64_t fallbackEvents{0};
    std::uint64_t kernelOverruns{0};
    std::string lastError;
    std::vector<NetworkEventRecord> events;
};

class NetworkEventRing {
public:
    explicit NetworkEventRing(std::size_t capacity);
    void push(NetworkEventRecord event);
    NetworkEventBatch batchAfter(std::uint64_t afterSequence, std::size_t maximum,
                                 const NetworkEventBatch& healthTemplate) const;
    std::uint64_t evictedEvents() const { return evictedEvents_; }
    std::uint64_t firstSequence() const;
    std::uint64_t lastSequence() const;

private:
    std::size_t capacity_{1};
    std::deque<NetworkEventRecord> events_;
    std::uint64_t evictedEvents_{0};
};

class NetworkEventMonitor {
public:
    explicit NetworkEventMonitor(std::size_t capacity,
                                 std::string backendPreference = "auto");
    bool startKernel(std::string& error);
    int kernelDescriptor() const;
    void drainKernel();
    void sample();
    NetworkEventBatch batchAfter(std::uint64_t afterSequence, std::size_t maximum) const;

private:
    static std::string key(const NetworkSocket& socket);
    static std::string endpointKey(NetworkEventKind kind, const NetworkSocket& socket);
    const NetworkSocket* findAttributedSocket(const ConntrackFlowEvent& flow,
                                               const SocketSnapshot& snapshot) const;
    void emit(NetworkEventKind kind, NetworkSocket socket, std::string origin,
              std::uint32_t kernelSequence);

    std::map<std::string, NetworkSocket> previous_;
    std::map<std::string, std::int64_t> recentEmissions_;
    bool initialized_{false};
    bool kernelActive_{false};
    std::string backendPreference_{"auto"};
    std::uint64_t nextSequence_{1};
    std::uint64_t kernelEvents_{0};
    std::uint64_t fallbackEvents_{0};
    std::uint64_t kernelOverruns_{0};
    std::string lastError_;
    ConntrackEventSource conntrack_;
    NetworkEventRing ring_;
};

std::string encodeNetworkEventRequest(std::uint64_t afterSequence, std::uint32_t maximum);
bool decodeNetworkEventRequest(const std::string& payload, std::uint64_t& afterSequence,
                               std::uint32_t& maximum, std::string& error);
std::string encodeNetworkEventBatch(const NetworkEventBatch& batch, std::size_t maxBytes,
                                    std::string& error);
bool decodeNetworkEventBatch(const std::string& payload, NetworkEventBatch& batch,
                             std::size_t maxBytes, std::string& error);

} // namespace rescue
