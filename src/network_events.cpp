#include "rescue/network_events.hpp"

#include "rescue/collectors.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <string>
#include <utility>
#include <vector>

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
        error = "network-event string exceeds uint32 length";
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
        error = "truncated network-event string length";
        return false;
    }
    if (length > maximum || offset > input.size() || input.size() - offset < length) {
        error = "invalid network-event string length";
        return false;
    }
    value.assign(reinterpret_cast<const char*>(input.data() + offset), length);
    offset += length;
    return true;
}

} // namespace

const char* networkEventKindName(NetworkEventKind kind) {
    switch (kind) {
        case NetworkEventKind::ListenerOpened: return "listener_opened";
        case NetworkEventKind::ListenerClosed: return "listener_closed";
        case NetworkEventKind::ConnectionOpened: return "connection_opened";
        case NetworkEventKind::ConnectionClosed: return "connection_closed";
    }
    return "unknown";
}

NetworkEventRing::NetworkEventRing(std::size_t capacity)
    : capacity_(std::max<std::size_t>(1U, capacity)) {}

void NetworkEventRing::push(NetworkEventRecord event) {
    if (events_.size() == capacity_) {
        events_.pop_front();
        ++evictedEvents_;
    }
    events_.push_back(std::move(event));
}

std::uint64_t NetworkEventRing::firstSequence() const {
    return events_.empty() ? 0U : events_.front().sequence;
}

std::uint64_t NetworkEventRing::lastSequence() const {
    return events_.empty() ? 0U : events_.back().sequence;
}

NetworkEventBatch NetworkEventRing::batchAfter(std::uint64_t afterSequence,
                                               std::size_t maximum,
                                               const NetworkEventBatch& healthTemplate) const {
    NetworkEventBatch result = healthTemplate;
    result.firstAvailableSequence = firstSequence();
    result.lastSequence = lastSequence();
    result.ringEvictions = evictedEvents_;
    maximum = std::max<std::size_t>(1U, maximum);
    for (const auto& event : events_) {
        if (event.sequence <= afterSequence) continue;
        result.events.push_back(event);
        if (result.events.size() >= maximum) break;
    }
    return result;
}

NetworkEventMonitor::NetworkEventMonitor(std::size_t capacity,
                                         std::string backendPreference)
    : backendPreference_(std::move(backendPreference)), ring_(capacity) {}

bool NetworkEventMonitor::startKernel(std::string& error) {
    if (backendPreference_ == "polling") {
        lastError_ = "kernel conntrack backend disabled by configuration";
        error = lastError_;
        return false;
    }
    if (!conntrack_.start(error)) {
        lastError_ = error;
        kernelActive_ = false;
        return false;
    }
    kernelActive_ = true;
    lastError_.clear();
    return true;
}

int NetworkEventMonitor::kernelDescriptor() const {
    return kernelActive_ ? conntrack_.descriptor() : -1;
}

std::string NetworkEventMonitor::key(const NetworkSocket& socket) {
    return socket.protocol + "|" + socket.localEndpoint + "|" + socket.remoteEndpoint +
           "|" + socket.state + "|" + std::to_string(socket.inode);
}

std::string NetworkEventMonitor::endpointKey(NetworkEventKind kind,
                                             const NetworkSocket& socket) {
    return std::to_string(static_cast<std::uint32_t>(kind)) + "|" + socket.protocol + "|" +
           socket.localEndpoint + "|" + socket.remoteEndpoint;
}

const NetworkSocket* NetworkEventMonitor::findAttributedSocket(
    const ConntrackFlowEvent& flow, const SocketSnapshot& snapshot) const {
    const NetworkSocket* reverse = nullptr;
    for (const auto& socket : snapshot.records) {
        if (!socket.connected || socket.protocol != flow.protocol) continue;
        if (socket.localEndpoint == flow.sourceEndpoint &&
            socket.remoteEndpoint == flow.destinationEndpoint) return &socket;
        if (socket.localEndpoint == flow.destinationEndpoint &&
            socket.remoteEndpoint == flow.sourceEndpoint) reverse = &socket;
    }
    return reverse;
}

void NetworkEventMonitor::emit(NetworkEventKind kind, NetworkSocket socket,
                               std::string origin, std::uint32_t kernelSequence) {
    const std::int64_t now = unixMilliseconds();
    const std::string dedupeKey = endpointKey(kind, socket);
    const auto previousEmission = recentEmissions_.find(dedupeKey);
    if (previousEmission != recentEmissions_.end() &&
        now - previousEmission->second >= 0 && now - previousEmission->second < 2000) return;
    recentEmissions_[dedupeKey] = now;
    for (auto iterator = recentEmissions_.begin(); iterator != recentEmissions_.end();) {
        if (now - iterator->second > 10000) iterator = recentEmissions_.erase(iterator);
        else ++iterator;
    }
    NetworkEventRecord event;
    event.sequence = nextSequence_++;
    event.receivedUnixMilliseconds = now;
    event.kind = kind;
    event.origin = std::move(origin);
    event.kernelSequence = kernelSequence;
    event.socket = std::move(socket);
    if (event.origin == "conntrack") ++kernelEvents_;
    else ++fallbackEvents_;
    ring_.push(std::move(event));
}

void NetworkEventMonitor::drainKernel() {
    if (!kernelActive_) return;
    std::vector<ConntrackFlowEvent> flows;
    conntrack_.drain(flows, kernelOverruns_, lastError_);
    if (flows.empty()) return;
    const auto processes = scanProcesses();
    const SocketSnapshot snapshot = scanSockets(processes);
    for (const auto& flow : flows) {
        NetworkSocket socket;
        if (const NetworkSocket* attributed = findAttributedSocket(flow, snapshot)) {
            socket = *attributed;
        } else {
            socket.protocol = flow.protocol;
            socket.localEndpoint = flow.sourceEndpoint;
            socket.remoteEndpoint = flow.destinationEndpoint;
            socket.state = flow.opened ? "CONNTRACK_NEW" : "CONNTRACK_DESTROY";
            socket.connected = true;
        }
        emit(flow.opened ? NetworkEventKind::ConnectionOpened
                         : NetworkEventKind::ConnectionClosed,
             std::move(socket), "conntrack", flow.netlinkSequence);
    }
}

void NetworkEventMonitor::sample() {
    const auto processes = scanProcesses();
    const SocketSnapshot snapshot = scanSockets(processes);
    std::map<std::string, NetworkSocket> current;
    for (const auto& socket : snapshot.records) {
        if (!socket.listening && !socket.connected) continue;
        current.emplace(key(socket), socket);
    }
    if (!initialized_) {
        previous_ = std::move(current);
        initialized_ = true;
        return;
    }
    for (const auto& [entryKey, socket] : current) {
        if (previous_.find(entryKey) != previous_.end()) continue;
        if (socket.listening) {
            emit(NetworkEventKind::ListenerOpened, socket, "proc-net-delta", 0U);
        } else if (!kernelActive_) {
            emit(NetworkEventKind::ConnectionOpened, socket, "proc-net-delta", 0U);
        }
    }
    for (const auto& [entryKey, socket] : previous_) {
        if (current.find(entryKey) != current.end()) continue;
        if (socket.listening) {
            emit(NetworkEventKind::ListenerClosed, socket, "proc-net-delta", 0U);
        } else if (!kernelActive_) {
            emit(NetworkEventKind::ConnectionClosed, socket, "proc-net-delta", 0U);
        }
    }
    previous_ = std::move(current);
}

NetworkEventBatch NetworkEventMonitor::batchAfter(std::uint64_t afterSequence,
                                                  std::size_t maximum) const {
    NetworkEventBatch health;
    health.backend = kernelActive_ ? "conntrack+proc-net-delta" : "proc-net-delta";
    health.available = true;
    health.subscribed = true;
    health.kernelAvailable = kernelActive_;
    health.kernelSubscribed = kernelActive_;
    health.fallbackActive = true;
    health.kernelEvents = kernelEvents_;
    health.fallbackEvents = fallbackEvents_;
    health.kernelOverruns = kernelOverruns_;
    health.droppedEvents = kernelOverruns_;
    health.lastError = lastError_;
    return ring_.batchAfter(afterSequence, maximum, health);
}

std::string encodeNetworkEventRequest(std::uint64_t afterSequence, std::uint32_t maximum) {
    Bytes output;
    appendU64(output, afterSequence);
    appendU32(output, maximum);
    return std::string(reinterpret_cast<const char*>(output.data()), output.size());
}

bool decodeNetworkEventRequest(const std::string& payload, std::uint64_t& afterSequence,
                               std::uint32_t& maximum, std::string& error) {
    const Bytes input(payload.begin(), payload.end());
    std::size_t offset = 0;
    if (!readU64(input, offset, afterSequence) || !readU32(input, offset, maximum) ||
        offset != input.size() || maximum == 0U || maximum > 10000U) {
        error = "invalid network-event request";
        return false;
    }
    return true;
}

std::string encodeNetworkEventBatch(const NetworkEventBatch& batch, std::size_t maxBytes,
                                    std::string& error) {
    if (batch.events.size() > 10000U) {
        error = "network-event batch contains too many events";
        return {};
    }
    Bytes output;
    appendU32(output, batch.schemaVersion);
    appendU32(output, batch.available ? 1U : 0U);
    appendU32(output, batch.subscribed ? 1U : 0U);
    appendU32(output, batch.kernelAvailable ? 1U : 0U);
    appendU32(output, batch.kernelSubscribed ? 1U : 0U);
    appendU32(output, batch.fallbackActive ? 1U : 0U);
    appendU64(output, batch.firstAvailableSequence);
    appendU64(output, batch.lastSequence);
    appendU64(output, batch.droppedEvents);
    appendU64(output, batch.ringEvictions);
    appendU64(output, batch.kernelEvents);
    appendU64(output, batch.fallbackEvents);
    appendU64(output, batch.kernelOverruns);
    if (!appendString(output, batch.backend, error) ||
        !appendString(output, batch.lastError, error)) return {};
    appendU32(output, static_cast<std::uint32_t>(batch.events.size()));
    for (const auto& event : batch.events) {
        appendU32(output, event.schemaVersion);
        appendU64(output, event.sequence);
        appendI64(output, event.receivedUnixMilliseconds);
        appendU32(output, static_cast<std::uint32_t>(event.kind));
        if (!appendString(output, event.origin, error)) return {};
        appendU32(output, event.kernelSequence);
        if (!appendString(output, event.socket.protocol, error) ||
            !appendString(output, event.socket.localEndpoint, error) ||
            !appendString(output, event.socket.remoteEndpoint, error) ||
            !appendString(output, event.socket.state, error)) return {};
        appendU64(output, event.socket.inode);
        appendI32(output, event.socket.socketUid);
        appendU32(output, event.socket.listening ? 1U : 0U);
        appendU32(output, event.socket.connected ? 1U : 0U);
        const std::size_t ownerCount = std::min<std::size_t>(event.socket.owners.size(), 16U);
        appendU32(output, static_cast<std::uint32_t>(ownerCount));
        for (std::size_t index = 0; index < ownerCount; ++index) {
            const auto& owner = event.socket.owners[index];
            appendI32(output, owner.pid);
            appendU64(output, owner.startTimeTicks);
            appendI32(output, owner.parentPid);
            appendI32(output, owner.uid);
            if (!appendString(output, owner.processName, error) ||
                !appendString(output, owner.executable, error) ||
                !appendString(output, owner.parentName, error) ||
                !appendString(output, owner.parentExecutable, error) ||
                !appendString(output, owner.netNamespace, error) ||
                !appendString(output, owner.cgroup, error)) return {};
        }
        if (output.size() > maxBytes) {
            error = "network-event batch exceeds frame limit";
            return {};
        }
    }
    return std::string(reinterpret_cast<const char*>(output.data()), output.size());
}

bool decodeNetworkEventBatch(const std::string& payload, NetworkEventBatch& batch,
                             std::size_t maxBytes, std::string& error) {
    if (payload.size() > maxBytes) {
        error = "network-event batch exceeds configured limit";
        return false;
    }
    const Bytes input(payload.begin(), payload.end());
    std::size_t offset = 0;
    std::uint32_t schema = 0, available = 0, subscribed = 0;
    std::uint32_t kernelAvailable = 0, kernelSubscribed = 0, fallbackActive = 0, count = 0;
    NetworkEventBatch result;
    if (!readU32(input, offset, schema) || !readU32(input, offset, available) ||
        !readU32(input, offset, subscribed) ||
        !readU32(input, offset, kernelAvailable) ||
        !readU32(input, offset, kernelSubscribed) ||
        !readU32(input, offset, fallbackActive) ||
        !readU64(input, offset, result.firstAvailableSequence) ||
        !readU64(input, offset, result.lastSequence) ||
        !readU64(input, offset, result.droppedEvents) ||
        !readU64(input, offset, result.ringEvictions) ||
        !readU64(input, offset, result.kernelEvents) ||
        !readU64(input, offset, result.fallbackEvents) ||
        !readU64(input, offset, result.kernelOverruns) ||
        !readString(input, offset, result.backend, 1024U, error) ||
        !readString(input, offset, result.lastError, 64U * 1024U, error) ||
        !readU32(input, offset, count)) {
        if (error.empty()) error = "truncated network-event batch";
        return false;
    }
    if (schema != 4U || available > 1U || subscribed > 1U ||
        kernelAvailable > 1U || kernelSubscribed > 1U || fallbackActive > 1U ||
        count > 10000U) {
        error = "invalid network-event batch header";
        return false;
    }
    result.schemaVersion = schema;
    result.available = available != 0U;
    result.subscribed = subscribed != 0U;
    result.kernelAvailable = kernelAvailable != 0U;
    result.kernelSubscribed = kernelSubscribed != 0U;
    result.fallbackActive = fallbackActive != 0U;
    result.events.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        NetworkEventRecord event;
        std::uint32_t kind = 0, listening = 0, connected = 0, ownerCount = 0;
        if (!readU32(input, offset, event.schemaVersion) ||
            !readU64(input, offset, event.sequence) ||
            !readI64(input, offset, event.receivedUnixMilliseconds) ||
            !readU32(input, offset, kind) ||
            !readString(input, offset, event.origin, 128U, error) ||
            !readU32(input, offset, event.kernelSequence) ||
            !readString(input, offset, event.socket.protocol, 128U, error) ||
            !readString(input, offset, event.socket.localEndpoint, 4096U, error) ||
            !readString(input, offset, event.socket.remoteEndpoint, 4096U, error) ||
            !readString(input, offset, event.socket.state, 128U, error) ||
            !readU64(input, offset, event.socket.inode) ||
            !readI32(input, offset, event.socket.socketUid) ||
            !readU32(input, offset, listening) || !readU32(input, offset, connected) ||
            !readU32(input, offset, ownerCount)) {
            if (error.empty()) error = "truncated network-event record";
            return false;
        }
        if (event.schemaVersion != 4U || event.sequence == 0U || kind < 1U || kind > 4U ||
            event.origin.empty() || event.origin.size() > 128U ||
            listening > 1U || connected > 1U || ownerCount > 16U) {
            error = "invalid network-event record";
            return false;
        }
        event.kind = static_cast<NetworkEventKind>(kind);
        event.socket.listening = listening != 0U;
        event.socket.connected = connected != 0U;
        event.socket.owners.reserve(ownerCount);
        for (std::uint32_t ownerIndex = 0; ownerIndex < ownerCount; ++ownerIndex) {
            SocketOwner owner;
            if (!readI32(input, offset, owner.pid) ||
                !readU64(input, offset, owner.startTimeTicks) ||
                !readI32(input, offset, owner.parentPid) ||
                !readI32(input, offset, owner.uid) ||
                !readString(input, offset, owner.processName, 64U * 1024U, error) ||
                !readString(input, offset, owner.executable, 1024U * 1024U, error) ||
                !readString(input, offset, owner.parentName, 64U * 1024U, error) ||
                !readString(input, offset, owner.parentExecutable, 1024U * 1024U, error) ||
                !readString(input, offset, owner.netNamespace, 64U * 1024U, error) ||
                !readString(input, offset, owner.cgroup, 1024U * 1024U, error)) {
                if (error.empty()) error = "truncated network-event owner";
                return false;
            }
            if (owner.pid <= 0 || owner.startTimeTicks == 0U) {
                error = "network-event owner lacks exact process identity";
                return false;
            }
            event.socket.owners.push_back(std::move(owner));
        }
        result.events.push_back(std::move(event));
    }
    if (offset != input.size()) {
        error = "trailing bytes in network-event batch";
        return false;
    }
    batch = std::move(result);
    return true;
}

} // namespace rescue
