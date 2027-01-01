#include "rescue/process_events.hpp"

#include "rescue/collectors.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <limits>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <string_view>
#include <sys/socket.h>
#include <unistd.h>

namespace rescue {
namespace {

using Bytes = std::vector<unsigned char>;

std::int64_t unixMilliseconds() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

void appendU32(Bytes& output, std::uint32_t value) {
    output.push_back(static_cast<unsigned char>((value >> 24U) & 0xffU));
    output.push_back(static_cast<unsigned char>((value >> 16U) & 0xffU));
    output.push_back(static_cast<unsigned char>((value >> 8U) & 0xffU));
    output.push_back(static_cast<unsigned char>(value & 0xffU));
}

void appendU64(Bytes& output, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        output.push_back(static_cast<unsigned char>(
            (value >> static_cast<unsigned int>(shift)) & 0xffU));
    }
}

void appendI32(Bytes& output, int value) {
    appendU32(output, static_cast<std::uint32_t>(static_cast<std::int32_t>(value)));
}

void appendI64(Bytes& output, std::int64_t value) {
    appendU64(output, static_cast<std::uint64_t>(value));
}

bool readU32(const Bytes& input, std::size_t& offset, std::uint32_t& value) {
    if (offset > input.size() || input.size() - offset < 4U) return false;
    value = (static_cast<std::uint32_t>(input[offset]) << 24U) |
            (static_cast<std::uint32_t>(input[offset + 1U]) << 16U) |
            (static_cast<std::uint32_t>(input[offset + 2U]) << 8U) |
            static_cast<std::uint32_t>(input[offset + 3U]);
    offset += 4U;
    return true;
}

bool readU64(const Bytes& input, std::size_t& offset, std::uint64_t& value) {
    if (offset > input.size() || input.size() - offset < 8U) return false;
    value = 0;
    for (int index = 0; index < 8; ++index) {
        value = (value << 8U) |
                static_cast<std::uint64_t>(input[offset + static_cast<std::size_t>(index)]);
    }
    offset += 8U;
    return true;
}

bool readI32(const Bytes& input, std::size_t& offset, int& value) {
    std::uint32_t raw = 0;
    if (!readU32(input, offset, raw)) return false;
    value = static_cast<int>(static_cast<std::int32_t>(raw));
    return true;
}

bool readI64(const Bytes& input, std::size_t& offset, std::int64_t& value) {
    std::uint64_t raw = 0;
    if (!readU64(input, offset, raw)) return false;
    value = static_cast<std::int64_t>(raw);
    return true;
}

bool appendString(Bytes& output, const std::string& value, std::string& error) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        error = "process-event string exceeds uint32 length";
        return false;
    }
    appendU32(output, static_cast<std::uint32_t>(value.size()));
    output.insert(output.end(), value.begin(), value.end());
    return true;
}

bool readString(const Bytes& input, std::size_t& offset, std::string& value,
                std::size_t maximum, std::string& error) {
    std::uint32_t length = 0;
    if (!readU32(input, offset, length)) {
        error = "truncated process-event string length";
        return false;
    }
    if (length > maximum || offset > input.size() || input.size() - offset < length) {
        error = "invalid process-event string length";
        return false;
    }
    value.assign(reinterpret_cast<const char*>(input.data() + offset), length);
    offset += length;
    return true;
}

std::uint64_t currentBootTicks() {
    timespec value{};
    const long ticksPerSecond = ::sysconf(_SC_CLK_TCK);
    if (ticksPerSecond <= 0 || ::clock_gettime(CLOCK_BOOTTIME, &value) != 0 ||
        value.tv_sec < 0 || value.tv_nsec < 0) return 0U;
    const auto seconds = static_cast<std::uint64_t>(value.tv_sec);
    const auto nanoseconds = static_cast<std::uint64_t>(value.tv_nsec);
    const auto ticks = static_cast<std::uint64_t>(ticksPerSecond);
    if (seconds > std::numeric_limits<std::uint64_t>::max() / ticks) return 0U;
    return seconds * ticks + (nanoseconds * ticks) / 1000000000U;
}

bool sendSubscription(int descriptor, proc_cn_mcast_op operation, std::string& error) {
    constexpr std::size_t payloadBytes = sizeof(cn_msg) + sizeof(proc_input);
    std::array<unsigned char, NLMSG_SPACE(payloadBytes)> buffer{};
    auto* header = reinterpret_cast<nlmsghdr*>(buffer.data());
    auto* connector = reinterpret_cast<cn_msg*>(NLMSG_DATA(header));
    auto* input = reinterpret_cast<proc_input*>(connector->data);

    header->nlmsg_len = static_cast<__u32>(NLMSG_LENGTH(payloadBytes));
    header->nlmsg_type = NLMSG_DONE;
    header->nlmsg_flags = 0;
    header->nlmsg_seq = 0;
    header->nlmsg_pid = static_cast<__u32>(::getpid());
    connector->id.idx = CN_IDX_PROC;
    connector->id.val = CN_VAL_PROC;
    connector->seq = 0;
    connector->ack = 0;
    connector->len = static_cast<__u16>(sizeof(*input));
    input->mcast_op = operation;
    input->event_type = static_cast<proc_cn_event>(PROC_EVENT_ALL);

    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    address.nl_pid = 0;
    address.nl_groups = CN_IDX_PROC;
    const ssize_t sent = ::sendto(descriptor, buffer.data(), header->nlmsg_len, 0,
                                  reinterpret_cast<const sockaddr*>(&address), sizeof(address));
    if (sent < 0 || static_cast<std::size_t>(sent) != header->nlmsg_len) {
        error = std::string("CN_PROC subscription failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

} // namespace

std::uint64_t eventCursorLoss(std::uint64_t afterSequence,
                              std::uint64_t firstAvailableSequence) {
    if (afterSequence == 0U || firstAvailableSequence == 0U ||
        firstAvailableSequence <= afterSequence) return 0U;
    const std::uint64_t distance = firstAvailableSequence - afterSequence;
    return distance > 1U ? distance - 1U : 0U;
}

const char* processEventKindName(ProcessEventKind kind) {
    switch (kind) {
        case ProcessEventKind::Fork: return "fork";
        case ProcessEventKind::Exec: return "exec";
        case ProcessEventKind::Exit: return "exit";
        case ProcessEventKind::Uid: return "uid";
        case ProcessEventKind::Gid: return "gid";
        case ProcessEventKind::Comm: return "comm";
        case ProcessEventKind::Ptrace: return "ptrace";
        case ProcessEventKind::Coredump: return "coredump";
    }
    return "unknown";
}

ProcessEventRing::ProcessEventRing(std::size_t capacity)
    : capacity_(std::max<std::size_t>(1U, capacity)) {}

void ProcessEventRing::push(ProcessEventRecord event) {
    if (events_.size() == capacity_) {
        events_.pop_front();
        ++evictedEvents_;
    }
    events_.push_back(std::move(event));
}

std::uint64_t ProcessEventRing::lastSequence() const {
    return events_.empty() ? 0U : events_.back().sequence;
}

std::uint64_t ProcessEventRing::firstSequence() const {
    return events_.empty() ? 0U : events_.front().sequence;
}

ProcessEventBatch ProcessEventRing::batchAfter(std::uint64_t afterSequence,
                                               std::size_t maximum,
                                               const ProcessEventBatch& healthTemplate) const {
    ProcessEventBatch result = healthTemplate;
    result.firstAvailableSequence = firstSequence();
    result.lastSequence = lastSequence();
    result.ringEvictions = evictedEvents_;
    result.droppedEvents = result.kernelSequenceGaps + result.socketDropEvents +
        result.overrunEvents;
    const std::size_t limit = std::max<std::size_t>(1U, maximum);
    result.events.reserve(std::min(limit, events_.size()));
    for (const auto& event : events_) {
        if (event.sequence <= afterSequence) continue;
        if (result.events.size() == limit) break;
        result.events.push_back(event);
    }
    return result;
}

ProcessEventMonitor::ProcessEventMonitor(std::size_t capacity) : ring_(capacity) {}

ProcessEventMonitor::~ProcessEventMonitor() { stop(); }

void ProcessEventMonitor::setError(const std::string& error) {
    lastError_ = error;
}

bool ProcessEventMonitor::start(std::string& error) {
    stop();
    descriptor_ = ::socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                           NETLINK_CONNECTOR);
    if (descriptor_ < 0) {
        error = std::string("CN_PROC socket failed: ") + std::strerror(errno);
        setError(error);
        return false;
    }

    int receiveBuffer = 16 * 1024 * 1024;
#ifdef SO_RCVBUFFORCE
    if (::setsockopt(descriptor_, SOL_SOCKET, SO_RCVBUFFORCE,
                     &receiveBuffer, sizeof(receiveBuffer)) != 0)
#endif
    {
        (void)::setsockopt(descriptor_, SOL_SOCKET, SO_RCVBUF,
                           &receiveBuffer, sizeof(receiveBuffer));
    }
    socklen_t receiveBufferLength = static_cast<socklen_t>(sizeof(receiveBuffer));
    if (::getsockopt(descriptor_, SOL_SOCKET, SO_RCVBUF,
                     &receiveBuffer, &receiveBufferLength) == 0 && receiveBuffer > 0) {
        receiveBufferBytes_ = static_cast<std::uint64_t>(receiveBuffer);
    }

    sockaddr_nl address{};
    address.nl_family = AF_NETLINK;
    address.nl_pid = static_cast<__u32>(::getpid());
    address.nl_groups = CN_IDX_PROC;
    if (::bind(descriptor_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        error = std::string("CN_PROC bind failed: ") + std::strerror(errno);
        setError(error);
        stop();
        return false;
    }
    subscriptionBootTicks_ = currentBootTicks();
    if (!sendSubscription(descriptor_, PROC_CN_MCAST_LISTEN, error)) {
        setError(error);
        stop();
        return false;
    }
    available_ = true;
    subscribed_ = true;
    lastError_.clear();
    return true;
}

void ProcessEventMonitor::stop() {
    if (descriptor_ >= 0) {
        std::string ignored;
        (void)sendSubscription(descriptor_, PROC_CN_MCAST_IGNORE, ignored);
        ::close(descriptor_);
    }
    descriptor_ = -1;
    available_ = false;
    subscribed_ = false;
    subscriptionBootTicks_ = 0U;
}

void ProcessEventMonitor::appendKernelEvent(const void* eventData,
                                            std::uint32_t connectorSequence) {
    proc_event event{};
    std::memcpy(&event, eventData, sizeof(event));

    if (event.what == PROC_EVENT_NONE) {
        if (event.event_data.ack.err != 0U) {
            subscribed_ = false;
            setError("CN_PROC kernel acknowledgement error " +
                     std::to_string(event.event_data.ack.err));
        } else {
            subscribed_ = true;
        }
        return;
    }

    const int eventCpu = static_cast<int>(event.cpu);
    auto sequenceIt = connectorSequencesByCpu_.find(eventCpu);
    if (sequenceIt != connectorSequencesByCpu_.end()) {
        const std::uint32_t expected = sequenceIt->second + 1U;
        if (connectorSequence != expected) {
            const std::uint32_t delta = connectorSequence - expected;
            // Connector sequence counters are maintained independently per CPU.
            // Count only forward gaps; a backwards jump is treated as a reset.
            if (delta < 0x80000000U) kernelSequenceGaps_ += delta;
        }
        sequenceIt->second = connectorSequence;
    } else {
        connectorSequencesByCpu_.emplace(eventCpu, connectorSequence);
    }

    ProcessEventRecord record;
    record.sequence = nextSequence_++;
    record.kernelTimestampNanoseconds = event.timestamp_ns;
    record.cpu = eventCpu;
    record.connectorSequence = connectorSequence;
    record.receivedUnixMilliseconds = unixMilliseconds();

    switch (event.what) {
        case PROC_EVENT_FORK:
            record.kind = ProcessEventKind::Fork;
            record.taskPid = event.event_data.fork.child_pid;
            record.taskTgid = event.event_data.fork.child_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.parentPid = event.event_data.fork.parent_pid;
            record.parentTgid = event.event_data.fork.parent_tgid;
            record.process = scanProcess(record.tgid);
            break;
        case PROC_EVENT_EXEC:
            record.kind = ProcessEventKind::Exec;
            record.taskPid = event.event_data.exec.process_pid;
            record.taskTgid = event.event_data.exec.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.process = scanProcess(record.tgid);
            record.parentPid = record.process.parentPid;
            record.parentTgid = record.process.parentPid;
            record.uid = record.process.uid;
            break;
        case PROC_EVENT_EXIT:
            record.kind = ProcessEventKind::Exit;
            record.taskPid = event.event_data.exit.process_pid;
            record.taskTgid = event.event_data.exit.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.parentPid = event.event_data.exit.parent_pid;
            record.parentTgid = event.event_data.exit.parent_tgid;
            record.exitCode = static_cast<int>(event.event_data.exit.exit_code);
            record.exitSignal = static_cast<int>(event.event_data.exit.exit_signal);
            break;
        case PROC_EVENT_UID:
            record.kind = ProcessEventKind::Uid;
            record.taskPid = event.event_data.id.process_pid;
            record.taskTgid = event.event_data.id.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.uid = static_cast<int>(event.event_data.id.e.euid);
            record.process = scanProcess(record.pid);
            record.parentPid = record.process.parentPid;
            break;
        case PROC_EVENT_GID:
            record.kind = ProcessEventKind::Gid;
            record.taskPid = event.event_data.id.process_pid;
            record.taskTgid = event.event_data.id.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.gid = static_cast<int>(event.event_data.id.e.egid);
            record.process = scanProcess(record.pid);
            record.parentPid = record.process.parentPid;
            break;
        case PROC_EVENT_COMM:
            record.kind = ProcessEventKind::Comm;
            record.taskPid = event.event_data.comm.process_pid;
            record.taskTgid = event.event_data.comm.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.comm.assign(event.event_data.comm.comm,
                               strnlen(event.event_data.comm.comm,
                                       sizeof(event.event_data.comm.comm)));
            record.process = scanProcess(record.pid);
            record.parentPid = record.process.parentPid;
            break;
        case PROC_EVENT_PTRACE:
            record.kind = ProcessEventKind::Ptrace;
            record.taskPid = event.event_data.ptrace.process_pid;
            record.taskTgid = event.event_data.ptrace.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.parentPid = event.event_data.ptrace.tracer_pid;
            record.parentTgid = event.event_data.ptrace.tracer_tgid;
            record.process = scanProcess(record.pid);
            break;
        case PROC_EVENT_COREDUMP:
            record.kind = ProcessEventKind::Coredump;
            record.taskPid = event.event_data.coredump.process_pid;
            record.taskTgid = event.event_data.coredump.process_tgid;
            record.pid = record.taskTgid;
            record.tgid = record.taskTgid;
            record.parentPid = event.event_data.coredump.parent_pid;
            record.parentTgid = event.event_data.coredump.parent_tgid;
            break;
        case PROC_EVENT_SID:
        case PROC_EVENT_NONZERO_EXIT:
        default:
            return;
    }

    if (record.process.pid <= 0 && record.pid > 0 && record.kind != ProcessEventKind::Exit) {
        record.process.pid = record.pid;
        record.process.parentPid = record.parentPid;
        record.process.uid = record.uid;
    }
    if (record.uid < 0 && record.process.uid >= 0) record.uid = record.process.uid;
    ring_.push(std::move(record));
}

void ProcessEventMonitor::handleDatagram(const unsigned char* data, std::size_t size) {
    if (size < sizeof(nlmsghdr)) return;
    unsigned int remaining = static_cast<unsigned int>(std::min<std::size_t>(
        size, static_cast<std::size_t>(std::numeric_limits<unsigned int>::max())));
    auto* header = reinterpret_cast<const nlmsghdr*>(data);
    for (; NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining)) {
        if (header->nlmsg_type == NLMSG_NOOP) continue;
        if (header->nlmsg_type == NLMSG_OVERRUN) {
            ++overrunEvents_;
            continue;
        }
        if (header->nlmsg_type == NLMSG_ERROR) {
            setError("CN_PROC netlink error message");
            continue;
        }
        const std::size_t payloadSize = static_cast<std::size_t>(NLMSG_PAYLOAD(header, 0));
        if (payloadSize < sizeof(cn_msg)) continue;
        const auto* connector = reinterpret_cast<const cn_msg*>(NLMSG_DATA(header));
        if (connector->id.idx != CN_IDX_PROC || connector->id.val != CN_VAL_PROC ||
            connector->len < sizeof(proc_event) ||
            payloadSize < sizeof(cn_msg) + connector->len) {
            continue;
        }
        appendKernelEvent(connector->data, connector->seq);
    }
}

void ProcessEventMonitor::drain() {
    if (descriptor_ < 0) return;
    unsigned char buffer[64U * 1024U];
    while (true) {
        const ssize_t received = ::recv(descriptor_, buffer, sizeof(buffer), MSG_DONTWAIT);
        if (received > 0) {
            handleDatagram(buffer, static_cast<std::size_t>(received));
            continue;
        }
        if (received == 0) {
            setError("CN_PROC socket closed");
            available_ = false;
            subscribed_ = false;
            return;
        }
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return;
        if (errno == ENOBUFS) {
            ++socketDropEvents_;
            setError("CN_PROC receive buffer overflow");
            continue;
        }
        setError(std::string("CN_PROC receive failed: ") + std::strerror(errno));
        available_ = false;
        subscribed_ = false;
        return;
    }
}

ProcessEventBatch ProcessEventMonitor::batchAfter(std::uint64_t afterSequence,
                                                  std::size_t maximum) const {
    ProcessEventBatch health;
    health.backend = "cn_proc";
    health.available = available_;
    health.subscribed = subscribed_;
    health.kernelSequenceGaps = kernelSequenceGaps_;
    health.socketDropEvents = socketDropEvents_;
    health.ringEvictions = ring_.evictedEvents();
    health.overrunEvents = overrunEvents_;
    health.droppedEvents = health.kernelSequenceGaps + health.socketDropEvents +
        health.overrunEvents;
    health.receiveBufferBytes = receiveBufferBytes_;
    health.subscriptionBootTicks = subscriptionBootTicks_;
    health.lastError = lastError_;
    return ring_.batchAfter(afterSequence, maximum, health);
}

std::string encodeProcessEventRequest(std::uint64_t afterSequence, std::uint32_t maximum) {
    Bytes bytes;
    appendU64(bytes, afterSequence);
    appendU32(bytes, maximum);
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

bool decodeProcessEventRequest(const std::string& payload, std::uint64_t& afterSequence,
                               std::uint32_t& maximum, std::string& error) {
    const Bytes bytes(payload.begin(), payload.end());
    std::size_t offset = 0;
    if (bytes.size() != 12U || !readU64(bytes, offset, afterSequence) ||
        !readU32(bytes, offset, maximum) || offset != bytes.size() ||
        maximum == 0U || maximum > 10000U) {
        error = "invalid process-event request payload";
        return false;
    }
    return true;
}

std::string encodeProcessEventBatch(const ProcessEventBatch& batch, std::size_t maxBytes,
                                    std::string& error) {
    if (batch.events.size() > 10000U) {
        error = "process-event batch contains too many events";
        return {};
    }
    Bytes output;
    appendU32(output, batch.schemaVersion);
    appendU32(output, batch.available ? 1U : 0U);
    appendU32(output, batch.subscribed ? 1U : 0U);
    appendU64(output, batch.firstAvailableSequence);
    appendU64(output, batch.lastSequence);
    appendU64(output, batch.droppedEvents);
    appendU64(output, batch.kernelSequenceGaps);
    appendU64(output, batch.socketDropEvents);
    appendU64(output, batch.ringEvictions);
    appendU64(output, batch.overrunEvents);
    appendU64(output, batch.receiveBufferBytes);
    appendU64(output, batch.subscriptionBootTicks);
    if (!appendString(output, batch.backend, error) ||
        !appendString(output, batch.lastError, error)) return {};
    appendU32(output, static_cast<std::uint32_t>(batch.events.size()));
    for (const auto& event : batch.events) {
        appendU32(output, event.schemaVersion);
        appendU64(output, event.sequence);
        appendU64(output, event.kernelTimestampNanoseconds);
        appendI32(output, event.cpu);
        appendU32(output, event.connectorSequence);
        appendI64(output, event.receivedUnixMilliseconds);
        appendU32(output, static_cast<std::uint32_t>(event.kind));
        appendI32(output, event.pid);
        appendI32(output, event.tgid);
        appendI32(output, event.taskPid);
        appendI32(output, event.taskTgid);
        appendI32(output, event.parentPid);
        appendI32(output, event.parentTgid);
        appendI32(output, event.uid);
        appendI32(output, event.gid);
        appendI32(output, event.exitCode);
        appendI32(output, event.exitSignal);
        appendI32(output, event.process.pid);
        appendI32(output, event.process.parentPid);
        appendI32(output, event.process.uid);
        appendI32(output, event.process.tracerPid);
        appendU64(output, event.process.startTimeTicks);
        if (!appendString(output, event.comm, error) ||
            !appendString(output, event.process.name, error) ||
            !appendString(output, event.process.exe, error) ||
            !appendString(output, event.process.commandLine, error) ||
            !appendString(output, event.process.netNamespace, error) ||
            !appendString(output, event.process.cgroup, error)) return {};
        if (output.size() > maxBytes) {
            error = "process-event batch exceeds frame limit";
            return {};
        }
    }
    if (output.size() > maxBytes) {
        error = "process-event batch exceeds frame limit";
        return {};
    }
    return std::string(reinterpret_cast<const char*>(output.data()), output.size());
}

bool decodeProcessEventBatch(const std::string& payload, ProcessEventBatch& batch,
                             std::size_t maxBytes, std::string& error) {
    if (payload.size() > maxBytes) {
        error = "process-event batch exceeds configured limit";
        return false;
    }
    const Bytes input(payload.begin(), payload.end());
    std::size_t offset = 0;
    std::uint32_t schema = 0, available = 0, subscribed = 0, count = 0;
    ProcessEventBatch result;
    if (!readU32(input, offset, schema) || !readU32(input, offset, available) ||
        !readU32(input, offset, subscribed) ||
        !readU64(input, offset, result.firstAvailableSequence) ||
        !readU64(input, offset, result.lastSequence) ||
        !readU64(input, offset, result.droppedEvents) ||
        !readU64(input, offset, result.kernelSequenceGaps) ||
        !readU64(input, offset, result.socketDropEvents) ||
        !readU64(input, offset, result.ringEvictions) ||
        !readU64(input, offset, result.overrunEvents) ||
        !readU64(input, offset, result.receiveBufferBytes) ||
        !readU64(input, offset, result.subscriptionBootTicks) ||
        !readString(input, offset, result.backend, 1024U, error) ||
        !readString(input, offset, result.lastError, 64U * 1024U, error) ||
        !readU32(input, offset, count)) {
        if (error.empty()) error = "truncated process-event batch";
        return false;
    }
    if (schema != 4U || available > 1U || subscribed > 1U || count > 10000U) {
        error = "invalid process-event batch header";
        return false;
    }
    result.schemaVersion = schema;
    result.available = available != 0U;
    result.subscribed = subscribed != 0U;
    result.events.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        ProcessEventRecord event;
        std::uint32_t kind = 0;
        if (!readU32(input, offset, event.schemaVersion) ||
            !readU64(input, offset, event.sequence) ||
            !readU64(input, offset, event.kernelTimestampNanoseconds) ||
            !readI32(input, offset, event.cpu) ||
            !readU32(input, offset, event.connectorSequence) ||
            !readI64(input, offset, event.receivedUnixMilliseconds) ||
            !readU32(input, offset, kind) ||
            !readI32(input, offset, event.pid) || !readI32(input, offset, event.tgid) ||
            !readI32(input, offset, event.taskPid) || !readI32(input, offset, event.taskTgid) ||
            !readI32(input, offset, event.parentPid) ||
            !readI32(input, offset, event.parentTgid) ||
            !readI32(input, offset, event.uid) || !readI32(input, offset, event.gid) ||
            !readI32(input, offset, event.exitCode) ||
            !readI32(input, offset, event.exitSignal) ||
            !readI32(input, offset, event.process.pid) ||
            !readI32(input, offset, event.process.parentPid) ||
            !readI32(input, offset, event.process.uid) ||
            !readI32(input, offset, event.process.tracerPid) ||
            !readU64(input, offset, event.process.startTimeTicks) ||
            !readString(input, offset, event.comm, 1024U, error) ||
            !readString(input, offset, event.process.name, 64U * 1024U, error) ||
            !readString(input, offset, event.process.exe, 1024U * 1024U, error) ||
            !readString(input, offset, event.process.commandLine, 64U * 1024U, error) ||
            !readString(input, offset, event.process.netNamespace, 64U * 1024U, error) ||
            !readString(input, offset, event.process.cgroup, 64U * 1024U, error)) {
            if (error.empty()) error = "truncated process-event record";
            return false;
        }
        if (event.schemaVersion != 4U || event.sequence == 0U || kind < 1U || kind > 8U) {
            error = "invalid process-event record";
            return false;
        }
        event.kind = static_cast<ProcessEventKind>(kind);
        result.events.push_back(std::move(event));
    }
    if (offset != input.size()) {
        error = "trailing bytes in process-event batch";
        return false;
    }
    batch = std::move(result);
    return true;
}

} // namespace rescue
