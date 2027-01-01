#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <string>
#include <vector>

namespace rescue {

enum class ProcessEventKind : std::uint32_t {
    Fork = 1,
    Exec = 2,
    Exit = 3,
    Uid = 4,
    Gid = 5,
    Comm = 6,
    Ptrace = 7,
    Coredump = 8
};

const char* processEventKindName(ProcessEventKind kind);

std::uint64_t eventCursorLoss(std::uint64_t afterSequence,
                              std::uint64_t firstAvailableSequence);

struct ProcessEventRecord {
    std::uint32_t schemaVersion{4};
    std::uint64_t sequence{0};
    std::uint64_t kernelTimestampNanoseconds{0};
    int cpu{-1};
    std::uint32_t connectorSequence{0};
    std::int64_t receivedUnixMilliseconds{0};
    ProcessEventKind kind{ProcessEventKind::Exec};
    int pid{-1};
    int tgid{-1};
    int taskPid{-1};
    int taskTgid{-1};
    int parentPid{-1};
    int parentTgid{-1};
    int uid{-1};
    int gid{-1};
    int exitCode{0};
    int exitSignal{0};
    std::string comm;
    ProcessInfo process;
};

struct ProcessEventBatch {
    std::uint32_t schemaVersion{4};
    std::string backend{"none"};
    bool available{false};
    bool subscribed{false};
    std::uint64_t firstAvailableSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t droppedEvents{0};
    std::uint64_t kernelSequenceGaps{0};
    std::uint64_t socketDropEvents{0};
    std::uint64_t ringEvictions{0};
    std::uint64_t overrunEvents{0};
    std::uint64_t receiveBufferBytes{0};
    std::uint64_t subscriptionBootTicks{0};
    std::string lastError;
    std::vector<ProcessEventRecord> events;
};

class ProcessEventRing {
public:
    explicit ProcessEventRing(std::size_t capacity);

    void push(ProcessEventRecord event);
    ProcessEventBatch batchAfter(std::uint64_t afterSequence, std::size_t maximum,
                                 const ProcessEventBatch& healthTemplate) const;
    std::uint64_t evictedEvents() const { return evictedEvents_; }
    std::uint64_t lastSequence() const;
    std::uint64_t firstSequence() const;

private:
    std::size_t capacity_{1};
    std::deque<ProcessEventRecord> events_;
    std::uint64_t evictedEvents_{0};
};

class ProcessEventMonitor {
public:
    explicit ProcessEventMonitor(std::size_t capacity);
    ~ProcessEventMonitor();

    ProcessEventMonitor(const ProcessEventMonitor&) = delete;
    ProcessEventMonitor& operator=(const ProcessEventMonitor&) = delete;

    bool start(std::string& error);
    void stop();
    int descriptor() const { return descriptor_; }
    void drain();
    ProcessEventBatch batchAfter(std::uint64_t afterSequence, std::size_t maximum) const;

private:
    friend struct ProcessEventTestAccess;

    void setError(const std::string& error);
    void handleDatagram(const unsigned char* data, std::size_t size);
    void appendKernelEvent(const void* eventData, std::uint32_t connectorSequence);

    int descriptor_{-1};
    bool available_{false};
    bool subscribed_{false};
    std::map<int, std::uint32_t> connectorSequencesByCpu_;
    std::uint64_t nextSequence_{1};
    std::uint64_t kernelSequenceGaps_{0};
    std::uint64_t socketDropEvents_{0};
    std::uint64_t overrunEvents_{0};
    std::uint64_t receiveBufferBytes_{0};
    std::uint64_t subscriptionBootTicks_{0};
    std::string lastError_;
    ProcessEventRing ring_;
};

std::string encodeProcessEventRequest(std::uint64_t afterSequence, std::uint32_t maximum);
bool decodeProcessEventRequest(const std::string& payload, std::uint64_t& afterSequence,
                               std::uint32_t& maximum, std::string& error);
std::string encodeProcessEventBatch(const ProcessEventBatch& batch, std::size_t maxBytes,
                                    std::string& error);
bool decodeProcessEventBatch(const std::string& payload, ProcessEventBatch& batch,
                             std::size_t maxBytes, std::string& error);

} // namespace rescue
