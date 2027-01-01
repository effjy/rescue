#pragma once

#include "rescue/memory_maps.hpp"
#include "rescue/network_events.hpp"
#include "rescue/process_events.hpp"
#include "rescue/resource_meter_inventory.hpp"
#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kCollectorProtocolMagic = 0x52534341U; // RSCA, protocol 13
inline constexpr std::uint16_t kCollectorProtocolVersion = 13U;
inline constexpr std::uint32_t kCollectorSnapshotSchemaVersion = 13U;
inline constexpr std::int64_t kResourceMeterSampleIntervalMs = 5000;
inline constexpr std::size_t kCollectorFrameHeaderBytes = 24U;
inline constexpr std::size_t kDefaultCollectorMaxFrameBytes = 8U * 1024U * 1024U;
inline constexpr std::size_t kCollectorPacketPayloadBytes = 48U * 1024U;

enum class CollectorMessageType : std::uint16_t {
    PingRequest = 1,
    SnapshotRequest = 2,
    ProcessEventsRequest = 3,
    NetworkEventsRequest = 4,
    WatchLeaseRequest = 5,
    PongResponse = 101,
    SnapshotResponse = 102,
    ProcessEventsResponse = 103,
    NetworkEventsResponse = 104,
    WatchLeaseResponse = 105,
    ErrorResponse = 199
};


struct CollectorFrame {
    CollectorMessageType type{CollectorMessageType::ErrorResponse};
    std::uint64_t sequence{0};
    std::string payload;
};

struct CollectorPong {
    std::string status;
    std::uint32_t protocolVersion{0U};
    std::uint32_t snapshotSchemaVersion{0U};
    std::string sessionId;
    std::int64_t startedUnixMs{0};
    bool processEvents{false};
    bool networkEvents{false};
    bool networkKernel{false};
};

bool collectorPongFromJson(const std::string& json, CollectorPong& pong,
                           std::size_t maxBytes, std::string& error);

struct CollectorSnapshot {
    std::uint32_t schemaVersion{kCollectorSnapshotSchemaVersion};
    std::uint64_t collectorSequence{0};
    std::int64_t capturedUnixMs{0};
    int collectorPid{-1};
    int collectorUid{-1};
    std::string collectorSessionId;
    std::int64_t collectorStartedUnixMs{0};
    std::uint64_t collectorUptimeMs{0};
    std::uint64_t collectorRequestsServed{0};
    std::uint64_t collectorResponseFailures{0};
    bool processEventAvailable{false};
    bool processEventSubscribed{false};
    std::uint64_t processEventSequence{0};
    std::uint64_t processEventSubscriptionBootTicks{0};
    std::uint64_t processEventDropped{0};
    std::uint64_t processEventKernelSequenceGaps{0};
    std::uint64_t processEventSocketDrops{0};
    std::uint64_t processEventRingEvictions{0};
    std::uint64_t processEventOverruns{0};
    std::uint64_t processEventReceiveBufferBytes{0};
    std::map<int, ProcessInfo> processes;
    MemoryMapSnapshot memoryMaps;
    SocketSnapshot sockets;
    std::set<std::string> modules;
    std::set<std::string> mounts;
    std::map<std::string, std::string> criticalHashes;
    std::map<std::string, std::string> sysctls;
    PersistenceSnapshot persistence;
    ResourceMeterInventory resourceMeters;
    int kernelTaint{0};
};

struct CollectorHealth {
    bool connected{false};
    bool peerVerified{false};
    int peerPid{-1};
    int peerUid{-1};
    int peerGid{-1};
    std::uint64_t requests{0};
    std::uint64_t failures{0};
    std::uint64_t lastSequence{0};
    std::string lastError;
};

std::vector<unsigned char> encodeCollectorFrame(const CollectorFrame& frame,
                                                std::size_t maxFrameBytes,
                                                std::string& error);
bool decodeCollectorFrame(const unsigned char* data, std::size_t size,
                          std::size_t maxFrameBytes, CollectorFrame& frame,
                          std::string& error);
bool sendCollectorFrame(int descriptor, const CollectorFrame& frame,
                        std::size_t maxFrameBytes, std::string& error);
bool receiveCollectorFrame(int descriptor, std::size_t maxFrameBytes,
                           CollectorFrame& frame, std::string& error);

std::string collectorSnapshotToJson(const CollectorSnapshot& snapshot);
bool collectorSnapshotFromJson(const std::string& json, CollectorSnapshot& snapshot,
                               std::size_t maxBytes, std::string& error);
struct CollectorSessionState {
    std::string sessionId;
    std::int64_t startedUnixMs{0};
    Clock::time_point startedMonotonic{};
    std::uint64_t requestsServed{0};
    std::uint64_t responseFailures{0};
};

CollectorSnapshot collectSystemSnapshot(std::uint64_t sequence,
                                        const CollectorSessionState& session,
                                        const MemoryMapScanLimits& memoryMapLimits =
                                            MemoryMapScanLimits{},
                                        const ResourceMeterInventory* cachedResourceMeters = nullptr);

class CollectorClient {
public:
    CollectorClient(std::string socketPath, std::size_t maxFrameBytes,
                    bool allowUnprivilegedPeer);
    ~CollectorClient();

    CollectorClient(const CollectorClient&) = delete;
    CollectorClient& operator=(const CollectorClient&) = delete;

    bool openWatchLease(std::string& error);
    void closeWatchLease();
    bool watchLeaseActive() const { return leaseDescriptor_ >= 0; }

    bool ping(std::string& error);
    bool ping(CollectorPong& pong, std::string& error);
    bool requestSnapshot(CollectorSnapshot& snapshot, std::string& error);
    bool requestProcessEvents(std::uint64_t afterSequence, std::uint32_t maximum,
                              ProcessEventBatch& batch, std::string& error);
    bool requestNetworkEvents(std::uint64_t afterSequence, std::uint32_t maximum,
                              NetworkEventBatch& batch, std::string& error);
    const CollectorHealth& health() const { return health_; }

private:
    bool connectVerified(int timeoutMs, int& descriptor, std::string& error);
    bool establishWatchLease(std::string& error);
    bool ensureWatchLease(std::string& error);
    bool transact(CollectorMessageType requestType, const std::string& requestPayload,
                  CollectorMessageType expectedResponse, CollectorFrame& response,
                  std::string& error);

    std::string socketPath_;
    std::size_t maxFrameBytes_{kDefaultCollectorMaxFrameBytes};
    bool allowUnprivilegedPeer_{false};
    std::uint64_t nextSequence_{1};
    int leaseDescriptor_{-1};
    bool watchLeaseRequested_{false};
    CollectorHealth health_;
};

struct CollectorServerOptions {
    std::string socketPath{"/run/rescue/collector.sock"};
    unsigned int socketMode{0660U};
    std::string socketGroup{"rescue"};
    std::size_t maxFrameBytes{kDefaultCollectorMaxFrameBytes};
    std::size_t processEventBuffer{65536};
    std::size_t networkEventBuffer{8192};
    int networkSampleMs{250};
    int idleExitMs{0};
    std::string networkBackend{"auto"};
    bool processEventsEnabled{true};
    bool networkEventsEnabled{true};
    bool allowNonRoot{false};
    MemoryMapScanLimits memoryMapLimits;
};

int runCollectorServer(const CollectorServerOptions& options);

} // namespace rescue
