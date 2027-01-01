#include "rescue/process_events.hpp"

#include <cstdlib>
#include <cstring>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <vector>
#include <iostream>
#include <string>

namespace rescue {

struct ProcessEventTestAccess {
    static void ingest(ProcessEventMonitor& monitor, const unsigned char* data, std::size_t size) {
        monitor.handleDatagram(data, size);
    }
};

} // namespace rescue

namespace {

int failures = 0;

void expect(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

rescue::ProcessEventRecord event(std::uint64_t sequence, int pid,
                                 rescue::ProcessEventKind kind) {
    rescue::ProcessEventRecord result;
    result.sequence = sequence;
    result.kernelTimestampNanoseconds = sequence * 100U;
    result.cpu = 2;
    result.connectorSequence = static_cast<std::uint32_t>(sequence + 10U);
    result.receivedUnixMilliseconds = 1700000000000LL + static_cast<long long>(sequence);
    result.kind = kind;
    result.pid = pid;
    result.tgid = pid;
    result.taskPid = pid;
    result.taskTgid = pid;
    result.parentPid = 1;
    result.uid = 1000;
    result.process.pid = pid;
    result.process.parentPid = 1;
    result.process.uid = 1000;
    result.process.name = "test";
    result.process.exe = "/usr/bin/test";
    result.process.startTimeTicks = 12345U + sequence;
    result.process.commandLine = "/usr/bin/test --fixture";
    result.process.netNamespace = "net:[4026531833]";
    result.process.cgroup = "/system.slice/test.service";
    return result;
}

std::vector<unsigned char> connectorExitDatagram(int cpu, std::uint32_t connectorSequence,
                                                  int taskPid, int tgid, int exitCode) {
    const std::size_t payloadBytes = sizeof(cn_msg) + sizeof(proc_event);
    std::vector<unsigned char> buffer(NLMSG_SPACE(payloadBytes), 0U);
    auto* header = reinterpret_cast<nlmsghdr*>(buffer.data());
    header->nlmsg_len = static_cast<__u32>(NLMSG_LENGTH(payloadBytes));
    header->nlmsg_type = NLMSG_DONE;
    auto* connector = reinterpret_cast<cn_msg*>(NLMSG_DATA(header));
    connector->id.idx = CN_IDX_PROC;
    connector->id.val = CN_VAL_PROC;
    connector->seq = connectorSequence;
    connector->len = static_cast<__u16>(sizeof(proc_event));
    proc_event kernelEvent{};
    kernelEvent.what = PROC_EVENT_EXIT;
    kernelEvent.cpu = static_cast<__u32>(cpu);
    kernelEvent.timestamp_ns = 123456789U + connectorSequence;
    kernelEvent.event_data.exit.process_pid = taskPid;
    kernelEvent.event_data.exit.process_tgid = tgid;
    kernelEvent.event_data.exit.parent_pid = 1;
    kernelEvent.event_data.exit.parent_tgid = 1;
    kernelEvent.event_data.exit.exit_code = static_cast<__u32>(exitCode);
    std::memcpy(connector->data, &kernelEvent, sizeof(kernelEvent));
    buffer.resize(header->nlmsg_len);
    return buffer;
}

} // namespace

int main() {
    rescue::ProcessEventRing ring(2);
    ring.push(event(1, 101, rescue::ProcessEventKind::Exec));
    ring.push(event(2, 102, rescue::ProcessEventKind::Exec));
    ring.push(event(3, 102, rescue::ProcessEventKind::Exit));

    rescue::ProcessEventBatch health;
    health.backend = "cn_proc";
    health.available = true;
    health.subscribed = true;
    const auto batch = ring.batchAfter(0, 10, health);
    expect(batch.firstAvailableSequence == 2 && batch.lastSequence == 3,
           "ring reports retained sequence range");
    expect(batch.ringEvictions == 1, "ring reports one retention eviction");
    expect(batch.droppedEvents == 0, "ring eviction alone is not telemetry loss");
    expect(batch.events.size() == 2 && batch.events.front().sequence == 2,
           "ring returns retained events in order");
    const auto currentCursorBatch = ring.batchAfter(2, 10, health);
    expect(currentCursorBatch.events.size() == 1 &&
               currentCursorBatch.events.front().sequence == 3 &&
               currentCursorBatch.droppedEvents == 0 &&
               currentCursorBatch.ringEvictions == 1,
           "current client cursor remains loss-free after retention eviction");
    const auto laggingCursorBatch = ring.batchAfter(0, 10, health);
    expect(laggingCursorBatch.droppedEvents == 0,
           "new client cursor zero does not reinterpret historical eviction as loss");

    expect(rescue::eventCursorLoss(7U, 10U) == 2U,
           "lagging cursor reports exact unavailable process-event count");
    expect(rescue::eventCursorLoss(2U, 3U) == 0U &&
               rescue::eventCursorLoss(0U, 10U) == 0U,
           "current and new client cursors do not report false loss");

    const std::string request = rescue::encodeProcessEventRequest(55, 512);
    std::uint64_t after = 0;
    std::uint32_t maximum = 0;
    std::string error;
    expect(rescue::decodeProcessEventRequest(request, after, maximum, error) &&
               after == 55 && maximum == 512,
           "process-event request round-trips");
    expect(!rescue::decodeProcessEventRequest("bad", after, maximum, error),
           "malformed process-event request is rejected");

    rescue::ProcessEventBatch original = batch;
    original.kernelSequenceGaps = 2;
    original.socketDropEvents = 1;
    original.ringEvictions = 3;
    original.droppedEvents = 7;
    original.overrunEvents = 4;
    original.receiveBufferBytes = 33554432U;
    original.subscriptionBootTicks = 987654U;
    original.lastError = "example";
    error.clear();
    const std::string encoded = rescue::encodeProcessEventBatch(original, 1024U * 1024U, error);
    expect(!encoded.empty() && error.empty(), "process-event batch encodes");
    rescue::ProcessEventBatch decoded;
    expect(rescue::decodeProcessEventBatch(encoded, decoded, 1024U * 1024U, error),
           "process-event batch decodes");
    expect(decoded.backend == "cn_proc" && decoded.available && decoded.subscribed &&
               decoded.events.size() == 2 && decoded.events[1].kind == rescue::ProcessEventKind::Exit &&
               decoded.events[0].process.exe == "/usr/bin/test" && decoded.events[0].cpu == 2 &&
               decoded.events[0].connectorSequence == 12 && decoded.events[0].taskPid == 102 &&
               decoded.events[0].taskTgid == 102 &&
               decoded.events[0].process.startTimeTicks == 12347U &&
               decoded.events[0].process.commandLine == "/usr/bin/test --fixture" &&
               decoded.events[0].process.netNamespace == "net:[4026531833]" &&
               decoded.events[0].process.cgroup == "/system.slice/test.service" &&
               decoded.kernelSequenceGaps == 2 && decoded.socketDropEvents == 1 &&
               decoded.ringEvictions == 3 && decoded.droppedEvents == 7 &&
               decoded.overrunEvents == 4 && decoded.receiveBufferBytes == 33554432U &&
               decoded.subscriptionBootTicks == 987654U,
           "process-event schema v4 preserves identity and loss-source fields");

    std::string truncated = encoded.substr(0, encoded.size() - 1U);
    expect(!rescue::decodeProcessEventBatch(truncated, decoded, 1024U * 1024U, error),
           "truncated process-event batch is rejected");

    rescue::ProcessEventMonitor monitor(16);
    const auto cpu2First = connectorExitDatagram(2, 5, 210, 210, 0);
    const auto cpu3First = connectorExitDatagram(3, 50, 311, 310, 1);
    const auto cpu2Gap = connectorExitDatagram(2, 7, 211, 211, 2);
    rescue::ProcessEventTestAccess::ingest(monitor, cpu2First.data(), cpu2First.size());
    rescue::ProcessEventTestAccess::ingest(monitor, cpu3First.data(), cpu3First.size());
    rescue::ProcessEventTestAccess::ingest(monitor, cpu2Gap.data(), cpu2Gap.size());
    const auto parsed = monitor.batchAfter(0, 16);
    expect(parsed.events.size() == 3, "CN_PROC datagrams produce process events");
    expect(parsed.events.size() >= 2 && parsed.events[0].cpu == 2 &&
               parsed.events[0].connectorSequence == 5 && parsed.events[0].taskPid == 210 &&
               parsed.events[0].taskTgid == 210 && parsed.events[1].cpu == 3 &&
               parsed.events[1].connectorSequence == 50 && parsed.events[1].taskPid == 311 &&
               parsed.events[1].taskTgid == 310,
           "CPU, connector sequence, task PID, and TGID metadata are retained");
    expect(parsed.droppedEvents == 1 && parsed.kernelSequenceGaps == 1 &&
               parsed.socketDropEvents == 0 && parsed.ringEvictions == 0,
           "connector loss accounting uses independent per-CPU sequences and source counters");

    if (failures != 0) return EXIT_FAILURE;
    std::cout << "process-event tests passed\n";
    return EXIT_SUCCESS;
}
