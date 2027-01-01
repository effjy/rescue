#include "rescue/collector_protocol.hpp"

#include "rescue/collectors.hpp"
#include "rescue/runtime.hpp"
#include "rescue/util.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <grp.h>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <poll.h>
#include <sstream>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

namespace rescue {
namespace {

using Bytes = std::vector<unsigned char>;

void appendU32(Bytes& out, std::uint32_t value) {
    out.push_back(static_cast<unsigned char>((value >> 24U) & 0xffU));
    out.push_back(static_cast<unsigned char>((value >> 16U) & 0xffU));
    out.push_back(static_cast<unsigned char>((value >> 8U) & 0xffU));
    out.push_back(static_cast<unsigned char>(value & 0xffU));
}

void appendU64(Bytes& out, std::uint64_t value) {
    for (int shift = 56; shift >= 0; shift -= 8) {
        out.push_back(static_cast<unsigned char>((value >> static_cast<unsigned int>(shift)) & 0xffU));
    }
}

bool readU32(const Bytes& input, std::size_t& offset, std::uint32_t& value) {
    if (input.size() - offset < 4U) return false;
    value = (static_cast<std::uint32_t>(input[offset]) << 24U) |
            (static_cast<std::uint32_t>(input[offset + 1U]) << 16U) |
            (static_cast<std::uint32_t>(input[offset + 2U]) << 8U) |
            static_cast<std::uint32_t>(input[offset + 3U]);
    offset += 4U;
    return true;
}

bool readU64(const Bytes& input, std::size_t& offset, std::uint64_t& value) {
    if (input.size() - offset < 8U) return false;
    value = 0;
    for (int index = 0; index < 8; ++index) {
        value = (value << 8U) | static_cast<std::uint64_t>(input[offset + static_cast<std::size_t>(index)]);
    }
    offset += 8U;
    return true;
}

void appendI32(Bytes& out, int value) {
    appendU32(out, static_cast<std::uint32_t>(static_cast<std::int32_t>(value)));
}

bool readI32(const Bytes& input, std::size_t& offset, int& value) {
    std::uint32_t raw = 0;
    if (!readU32(input, offset, raw)) return false;
    value = static_cast<int>(static_cast<std::int32_t>(raw));
    return true;
}

bool appendString(Bytes& out, const std::string& value, std::string& error) {
    if (value.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        error = "collector string is too large";
        return false;
    }
    appendU32(out, static_cast<std::uint32_t>(value.size()));
    out.insert(out.end(), value.begin(), value.end());
    return true;
}

bool readString(const Bytes& input, std::size_t& offset, std::string& value,
                std::size_t maxStringBytes, std::string& error) {
    std::uint32_t length = 0;
    if (!readU32(input, offset, length)) { error = "truncated collector string length"; return false; }
    if (length > maxStringBytes || input.size() - offset < length) {
        error = "invalid collector string length";
        return false;
    }
    value.assign(reinterpret_cast<const char*>(input.data() + offset), length);
    offset += length;
    return true;
}

const char kBase64Alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64Encode(const Bytes& input) {
    std::string output;
    output.reserve(((input.size() + 2U) / 3U) * 4U);
    for (std::size_t offset = 0; offset < input.size(); offset += 3U) {
        const std::uint32_t a = input[offset];
        const std::uint32_t b = offset + 1U < input.size() ? input[offset + 1U] : 0U;
        const std::uint32_t c = offset + 2U < input.size() ? input[offset + 2U] : 0U;
        const std::uint32_t block = (a << 16U) | (b << 8U) | c;
        output.push_back(kBase64Alphabet[(block >> 18U) & 0x3fU]);
        output.push_back(kBase64Alphabet[(block >> 12U) & 0x3fU]);
        output.push_back(offset + 1U < input.size() ? kBase64Alphabet[(block >> 6U) & 0x3fU] : '=');
        output.push_back(offset + 2U < input.size() ? kBase64Alphabet[block & 0x3fU] : '=');
    }
    return output;
}

int base64Value(char character) {
    if (character >= 'A' && character <= 'Z') return character - 'A';
    if (character >= 'a' && character <= 'z') return character - 'a' + 26;
    if (character >= '0' && character <= '9') return character - '0' + 52;
    if (character == '+') return 62;
    if (character == '/') return 63;
    return -1;
}

bool base64Decode(const std::string& input, Bytes& output, std::string& error) {
    if (input.size() % 4U != 0U) { error = "invalid base64 length"; return false; }
    output.clear();
    output.reserve((input.size() / 4U) * 3U);
    for (std::size_t offset = 0; offset < input.size(); offset += 4U) {
        int values[4]{};
        int padding = 0;
        for (int index = 0; index < 4; ++index) {
            const char character = input[offset + static_cast<std::size_t>(index)];
            if (character == '=') {
                values[index] = 0;
                ++padding;
                if (index < 2) { error = "invalid base64 padding"; return false; }
            } else {
                if (padding != 0) { error = "invalid base64 padding order"; return false; }
                values[index] = base64Value(character);
                if (values[index] < 0) { error = "invalid base64 character"; return false; }
            }
        }
        if (padding > 2 || (padding != 0 && offset + 4U != input.size())) {
            error = "invalid base64 padding";
            return false;
        }
        const std::uint32_t block = (static_cast<std::uint32_t>(values[0]) << 18U) |
                                    (static_cast<std::uint32_t>(values[1]) << 12U) |
                                    (static_cast<std::uint32_t>(values[2]) << 6U) |
                                    static_cast<std::uint32_t>(values[3]);
        output.push_back(static_cast<unsigned char>((block >> 16U) & 0xffU));
        if (padding < 2) output.push_back(static_cast<unsigned char>((block >> 8U) & 0xffU));
        if (padding < 1) output.push_back(static_cast<unsigned char>(block & 0xffU));
    }
    return true;
}

std::string jsonEscape(const std::string& value) {
    std::ostringstream output;
    for (const char rawCharacter : value) {
        const auto character = static_cast<unsigned char>(rawCharacter);
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\b': output << "\\b"; break;
            case '\f': output << "\\f"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20U) {
                    static const char hex[] = "0123456789abcdef";
                    output << "\\u00" << hex[(character >> 4U) & 0x0fU] << hex[character & 0x0fU];
                } else output << static_cast<char>(character);
        }
    }
    return output.str();
}

class FixedJsonParser {
public:
    explicit FixedJsonParser(const std::string& input) : input_(input) {}

    bool literal(std::string_view expected) {
        if (input_.compare(offset_, expected.size(), expected) != 0) return false;
        offset_ += expected.size();
        return true;
    }

    bool boolean(bool& value) {
        if (literal("true")) { value = true; return true; }
        if (literal("false")) { value = false; return true; }
        return false;
    }

    bool unsignedInteger(std::uint64_t& value) {
        if (offset_ >= input_.size() || input_[offset_] < '0' || input_[offset_] > '9') return false;
        value = 0;
        while (offset_ < input_.size() && input_[offset_] >= '0' && input_[offset_] <= '9') {
            const unsigned int digit = static_cast<unsigned int>(input_[offset_] - '0');
            if (value > (std::numeric_limits<std::uint64_t>::max() - digit) / 10U) return false;
            value = value * 10U + digit;
            ++offset_;
        }
        return true;
    }

    bool signedInteger(std::int64_t& value) {
        bool negative = false;
        if (offset_ < input_.size() && input_[offset_] == '-') { negative = true; ++offset_; }
        std::uint64_t raw = 0;
        if (!unsignedInteger(raw)) return false;
        const std::uint64_t positiveLimit = static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max());
        if ((!negative && raw > positiveLimit) || (negative && raw > positiveLimit + 1U)) return false;
        if (negative && raw == positiveLimit + 1U) value = std::numeric_limits<std::int64_t>::min();
        else value = negative ? -static_cast<std::int64_t>(raw) : static_cast<std::int64_t>(raw);
        return true;
    }

    bool string(std::string& value) {
        if (offset_ >= input_.size() || input_[offset_] != '"') return false;
        ++offset_;
        value.clear();
        while (offset_ < input_.size()) {
            const char character = input_[offset_++];
            if (character == '"') return true;
            if (character == '\\') {
                if (offset_ >= input_.size()) return false;
                const char escaped = input_[offset_++];
                switch (escaped) {
                    case '"': value.push_back('"'); break;
                    case '\\': value.push_back('\\'); break;
                    case '/': value.push_back('/'); break;
                    case 'b': value.push_back('\b'); break;
                    case 'f': value.push_back('\f'); break;
                    case 'n': value.push_back('\n'); break;
                    case 'r': value.push_back('\r'); break;
                    case 't': value.push_back('\t'); break;
                    default: return false;
                }
            } else {
                if (static_cast<unsigned char>(character) < 0x20U) return false;
                value.push_back(character);
            }
        }
        return false;
    }

    bool finished() const { return offset_ == input_.size(); }

private:
    const std::string& input_;
    std::size_t offset_{0};
};

Bytes encodeProcesses(const std::map<int, ProcessInfo>& processes, std::string& error) {
    Bytes output;
    appendU32(output, static_cast<std::uint32_t>(processes.size()));
    for (const auto& [pid, process] : processes) {
        appendI32(output, pid);
        appendI32(output, process.parentPid);
        appendI32(output, process.uid);
        appendI32(output, process.tracerPid);
        appendU64(output, process.startTimeTicks);
        if (!appendString(output, process.name, error) ||
            !appendString(output, process.exe, error) ||
            !appendString(output, process.commandLine, error) ||
            !appendString(output, process.netNamespace, error) ||
            !appendString(output, process.cgroup, error)) return {};
    }
    return output;
}

bool decodeProcesses(const Bytes& input, std::map<int, ProcessInfo>& processes, std::string& error) {
    std::size_t offset = 0;
    std::uint32_t count = 0;
    if (!readU32(input, offset, count) || count > 1000000U) { error = "invalid process count"; return false; }
    processes.clear();
    for (std::uint32_t index = 0; index < count; ++index) {
        ProcessInfo process;
        if (!readI32(input, offset, process.pid) || !readI32(input, offset, process.parentPid) ||
            !readI32(input, offset, process.uid) || !readI32(input, offset, process.tracerPid) ||
            !readU64(input, offset, process.startTimeTicks) ||
            !readString(input, offset, process.name, 1024U * 1024U, error) ||
            !readString(input, offset, process.exe, 1024U * 1024U, error) ||
            !readString(input, offset, process.commandLine, 64U * 1024U, error) ||
            !readString(input, offset, process.netNamespace, 1024U * 1024U, error) ||
            !readString(input, offset, process.cgroup, 1024U * 1024U, error)) return false;
        if (process.pid <= 0 || processes.find(process.pid) != processes.end()) {
            error = "invalid or duplicate process PID";
            return false;
        }
        processes.emplace(process.pid, std::move(process));
    }
    if (offset != input.size()) { error = "trailing process payload bytes"; return false; }
    return true;
}


bool validateMemoryMapSnapshot(const MemoryMapSnapshot& snapshot,
                               std::string& error) {
    if (snapshot.backend != "proc-maps") {
        error = "invalid executable memory-map backend";
        return false;
    }
    if (snapshot.processesScanned > snapshot.processesConsidered ||
        snapshot.unreadableProcesses >
            snapshot.processesConsidered - snapshot.processesScanned ||
        snapshot.skippedProcesses != snapshot.processesConsidered -
            snapshot.processesScanned - snapshot.unreadableProcesses) {
        error = "executable memory-map process counters are inconsistent";
        return false;
    }
    const std::uint64_t retainedRecords =
        static_cast<std::uint64_t>(snapshot.records.size());
    if (retainedRecords > snapshot.executableMappings ||
        snapshot.recordsTruncated !=
            snapshot.executableMappings - retainedRecords) {
        error = "executable memory-map retention counters are inconsistent";
        return false;
    }
    const bool missingTruncationReason = snapshot.truncated && snapshot.available &&
        snapshot.skippedProcesses == 0U && snapshot.recordsTruncated == 0U &&
        snapshot.processesTruncated == 0U && snapshot.malformedLines == 0U &&
        snapshot.oversizedLines == 0U && snapshot.unreadableProcesses == 0U;
    if (snapshot.processesTruncated > snapshot.processesScanned ||
        missingTruncationReason ||
        (!snapshot.truncated &&
         (snapshot.skippedProcesses != 0U || snapshot.recordsTruncated != 0U ||
          snapshot.processesTruncated != 0U))) {
        error = "executable memory-map truncation counters are inconsistent";
        return false;
    }
    if (snapshot.anonymousExecutableMappings > snapshot.executableMappings ||
        snapshot.memfdExecutableMappings > snapshot.executableMappings ||
        snapshot.deletedExecutableMappings > snapshot.executableMappings ||
        snapshot.writableExecutableMappings > snapshot.executableMappings ||
        snapshot.specialExecutableMappings > snapshot.executableMappings) {
        error = "executable memory-map class counters exceed the total";
        return false;
    }
    if (snapshot.memfdExecutableMappings >
            snapshot.executableMappings - snapshot.anonymousExecutableMappings ||
        snapshot.specialExecutableMappings > snapshot.executableMappings -
            snapshot.anonymousExecutableMappings -
            snapshot.memfdExecutableMappings) {
        error = "exclusive executable memory-map class counters exceed the total";
        return false;
    }
    if (!snapshot.available &&
        (!snapshot.records.empty() || snapshot.processesScanned != 0U ||
         snapshot.linesScanned != 0U || snapshot.executableMappings != 0U ||
         snapshot.recordsTruncated != 0U || snapshot.processesTruncated != 0U ||
         snapshot.anonymousExecutableMappings != 0U ||
         snapshot.memfdExecutableMappings != 0U ||
         snapshot.deletedExecutableMappings != 0U ||
         snapshot.writableExecutableMappings != 0U ||
         snapshot.specialExecutableMappings != 0U)) {
        error = "unavailable executable memory-map snapshot contains scan results";
        return false;
    }

    std::uint64_t retainedAnonymous = 0U;
    std::uint64_t retainedMemfd = 0U;
    std::uint64_t retainedDeleted = 0U;
    std::uint64_t retainedWritable = 0U;
    std::uint64_t retainedSpecial = 0U;
    for (const auto& mapping : snapshot.records) {
        if (mapping.kind == ExecutableMappingKind::Anonymous) ++retainedAnonymous;
        if (mapping.kind == ExecutableMappingKind::Memfd) ++retainedMemfd;
        if (mapping.kind == ExecutableMappingKind::Deleted) ++retainedDeleted;
        if (mapping.writable) ++retainedWritable;
        if (mapping.kind == ExecutableMappingKind::Special) ++retainedSpecial;
    }
    if (retainedAnonymous > snapshot.anonymousExecutableMappings ||
        retainedMemfd > snapshot.memfdExecutableMappings ||
        retainedDeleted > snapshot.deletedExecutableMappings ||
        retainedWritable > snapshot.writableExecutableMappings ||
        retainedSpecial > snapshot.specialExecutableMappings) {
        error = "retained executable memory-map records exceed class counters";
        return false;
    }
    return true;
}

Bytes encodeMemoryMaps(const MemoryMapSnapshot& snapshot,
                       const std::map<int, ProcessInfo>& processes,
                       std::string& error) {
    if (!validateMemoryMapSnapshot(snapshot, error)) return {};
    Bytes output;
    if (snapshot.records.size() > 1000000U) {
        error = "too many executable memory-map records";
        return {};
    }
    appendU32(output, static_cast<std::uint32_t>(snapshot.records.size()));
    const ExecutableMapping* previous = nullptr;
    for (const auto& mapping : snapshot.records) {
        const auto process = processes.find(mapping.pid);
        if (mapping.pid <= 0 || mapping.processStartTimeTicks == 0U ||
            mapping.startAddress >= mapping.endAddress || !mapping.executable ||
            !executableMappingClassificationValid(mapping) ||
            process == processes.end() ||
            process->second.startTimeTicks != mapping.processStartTimeTicks ||
            (previous != nullptr &&
             (mapping.pid < previous->pid ||
              (mapping.pid == previous->pid &&
               mapping.startAddress <= previous->startAddress)))) {
            error = "invalid executable memory-map record";
            return {};
        }
        appendI32(output, mapping.pid);
        appendU64(output, mapping.processStartTimeTicks);
        appendU64(output, mapping.startAddress);
        appendU64(output, mapping.endAddress);
        appendU64(output, mapping.fileOffset);
        appendU64(output, mapping.inode);
        std::uint32_t flags = mapping.readable ? 1U : 0U;
        if (mapping.writable) flags |= 2U;
        if (mapping.executable) flags |= 4U;
        if (mapping.privateMapping) flags |= 8U;
        if (mapping.deleted) flags |= 16U;
        appendU32(output, flags);
        appendU32(output, static_cast<std::uint32_t>(mapping.kind));
        if (!appendString(output, mapping.device, error) ||
            !appendString(output, mapping.path, error)) return {};
        previous = &mapping;
    }
    return output;
}

bool decodeMemoryMaps(const Bytes& input,
                      const std::map<int, ProcessInfo>& processes,
                      MemoryMapSnapshot& snapshot,
                      std::string& error) {
    std::size_t offset = 0U;
    std::uint32_t count = 0U;
    if (!readU32(input, offset, count) || count > 1000000U) {
        error = "invalid executable memory-map count";
        return false;
    }
    snapshot.records.clear();
    snapshot.records.reserve(count);
    for (std::uint32_t index = 0U; index < count; ++index) {
        ExecutableMapping mapping;
        std::uint32_t flags = 0U;
        std::uint32_t kind = 0U;
        if (!readI32(input, offset, mapping.pid) ||
            !readU64(input, offset, mapping.processStartTimeTicks) ||
            !readU64(input, offset, mapping.startAddress) ||
            !readU64(input, offset, mapping.endAddress) ||
            !readU64(input, offset, mapping.fileOffset) ||
            !readU64(input, offset, mapping.inode) ||
            !readU32(input, offset, flags) || flags > 31U ||
            !readU32(input, offset, kind) || kind > 4U ||
            !readString(input, offset, mapping.device, 128U, error) ||
            !readString(input, offset, mapping.path, 4096U, error)) {
            if (error.empty()) error = "invalid executable memory-map record";
            return false;
        }
        mapping.readable = (flags & 1U) != 0U;
        mapping.writable = (flags & 2U) != 0U;
        mapping.executable = (flags & 4U) != 0U;
        mapping.privateMapping = (flags & 8U) != 0U;
        mapping.deleted = (flags & 16U) != 0U;
        mapping.kind = static_cast<ExecutableMappingKind>(kind);
        const auto process = processes.find(mapping.pid);
        if (process == processes.end() || mapping.pid <= 0 ||
            mapping.processStartTimeTicks == 0U ||
            mapping.processStartTimeTicks != process->second.startTimeTicks ||
            mapping.startAddress >= mapping.endAddress || !mapping.executable ||
            !executableMappingClassificationValid(mapping)) {
            error = "memory-map record does not match process inventory";
            return false;
        }
        if (!snapshot.records.empty()) {
            const auto& previous = snapshot.records.back();
            if (mapping.pid < previous.pid ||
                (mapping.pid == previous.pid &&
                 mapping.startAddress <= previous.startAddress)) {
                error = "memory-map records are duplicate or out of canonical order";
                return false;
            }
        }
        snapshot.records.push_back(std::move(mapping));
    }
    if (offset != input.size()) {
        error = "trailing executable memory-map payload bytes";
        return false;
    }
    return true;
}

Bytes encodeNetworkSockets(const SocketSnapshot& sockets, std::string& error) {
    Bytes output;
    if (sockets.records.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        error = "too many network socket records";
        return {};
    }
    appendU32(output, static_cast<std::uint32_t>(sockets.records.size()));
    for (const auto& record : sockets.records) {
        if (!appendString(output, record.protocol, error) ||
            !appendString(output, record.localEndpoint, error) ||
            !appendString(output, record.remoteEndpoint, error) ||
            !appendString(output, record.state, error)) return {};
        appendU64(output, record.inode);
        appendI32(output, record.socketUid);
        std::uint32_t flags = record.listening ? 1U : 0U;
        if (record.connected) flags |= 2U;
        appendU32(output, flags);
        if (record.owners.size() > 4096U) { error = "too many socket owners"; return {}; }
        appendU32(output, static_cast<std::uint32_t>(record.owners.size()));
        for (const auto& owner : record.owners) {
            if (owner.pid <= 0) { error = "invalid socket owner PID"; return {}; }
            appendI32(output, owner.pid);
        }
    }
    return output;
}

Bytes encodePersistenceSurfaceCoverage(
    const std::vector<PersistenceSurfaceCoverageRecord>& records,
    std::string& error) {
    Bytes output;
    if (records.size() > 100000U) {
        error = "too many persistence surface coverage records";
        return {};
    }
    appendU32(output, static_cast<std::uint32_t>(records.size()));
    std::set<std::string> identities;
    for (const auto& record : records) {
        const auto state = static_cast<std::uint32_t>(record.state);
        if (state > static_cast<std::uint32_t>(PersistenceSurfaceCoverageState::Indeterminate)) {
            error = "invalid persistence surface coverage state";
            return {};
        }
        const std::string identity = canonicalFrame({record.category, record.path});
        if (!identities.insert(identity).second) {
            error = "duplicate persistence surface coverage identity";
            return {};
        }
        if (!appendString(output, record.path, error) ||
            !appendString(output, record.category, error) ||
            !appendString(output, record.reason, error)) return {};
        appendU32(output, record.recursive ? 1U : 0U);
        appendU32(output, state);
        appendU64(output, record.entriesObserved);
        appendU64(output, record.errorsObserved);
    }
    return output;
}

bool decodePersistenceSurfaceCoverage(
    const Bytes& input, std::vector<PersistenceSurfaceCoverageRecord>& records,
    std::string& error) {
    std::size_t offset = 0U;
    std::uint32_t count = 0U;
    if (!readU32(input, offset, count) || count > 100000U) {
        error = "invalid persistence surface coverage count";
        return false;
    }
    records.clear();
    records.reserve(count);
    std::set<std::string> identities;
    for (std::uint32_t index = 0U; index < count; ++index) {
        PersistenceSurfaceCoverageRecord record;
        std::uint32_t recursive = 0U;
        std::uint32_t state = 0U;
        if (!readString(input, offset, record.path, 1024U * 1024U, error) ||
            !readString(input, offset, record.category, 1024U * 1024U, error) ||
            !readString(input, offset, record.reason, 1024U * 1024U, error) ||
            !readU32(input, offset, recursive) || recursive > 1U ||
            !readU32(input, offset, state) ||
            state > static_cast<std::uint32_t>(PersistenceSurfaceCoverageState::Indeterminate) ||
            !readU64(input, offset, record.entriesObserved) ||
            !readU64(input, offset, record.errorsObserved)) {
            if (error.empty()) error = "invalid persistence surface coverage record";
            return false;
        }
        if (record.path.empty() || record.category.empty()) {
            error = "persistence surface coverage record has empty identity";
            return false;
        }
        record.recursive = recursive != 0U;
        record.state = static_cast<PersistenceSurfaceCoverageState>(state);
        const std::string identity = canonicalFrame({record.category, record.path});
        if (!identities.insert(identity).second) {
            error = "duplicate persistence surface coverage identity";
            return false;
        }
        records.push_back(std::move(record));
    }
    if (offset != input.size()) {
        error = "trailing persistence surface coverage payload bytes";
        return false;
    }
    return true;
}


Bytes encodeResourceMeterInventory(const ResourceMeterInventory& inventory,
                                   std::string& error) {
    std::string validationError;
    if (!validateResourceMeterInventory(inventory, validationError)) {
        error = "invalid RIVET resource-meter inventory: " + validationError;
        return {};
    }
    if (inventory.records.size() > 1024U || inventory.sampledUnixMs <= 0) {
        error = "invalid RIVET resource-meter inventory bounds";
        return {};
    }
    Bytes output;
    appendU32(output, inventory.schemaVersion);
    appendU64(output, static_cast<std::uint64_t>(inventory.sampledUnixMs));
    appendU64(output, static_cast<std::uint64_t>(std::max<std::int64_t>(0, inventory.previousSampledUnixMs)));
    appendU64(output, inventory.deltaWindowMs);
    appendU32(output, inventory.deltaWindowReady ? 1U : 0U);
    appendU32(output, inventory.deltaWindowBounded ? 1U : 0U);
    appendU64(output, inventory.deltaValuesCompared);
    appendU64(output, inventory.resetOrWrapValues);
    appendU64(output, inventory.gaugeChanges);
    appendU64(output, inventory.deltaOmittedValues);
    appendU64(output, inventory.omittedRecords);
    appendU64(output, inventory.cgroupsConsidered);
    appendU64(output, inventory.cgroupsSampled);
    appendU64(output, inventory.interfacesConsidered);
    appendU64(output, inventory.interfacesSampled);
    appendU64(output, inventory.blockDevicesConsidered);
    appendU64(output, inventory.blockDevicesSampled);
    appendU32(output, inventory.assessmentComplete ? 1U : 0U);
    appendU64(output, inventory.omittedPrincipalSets);
    appendU32(output, inventory.attributionAssessmentComplete ? 1U : 0U);
    appendU32(output, static_cast<std::uint32_t>(inventory.principalSets.size()));
    appendU32(output, static_cast<std::uint32_t>(inventory.records.size()));
    for (const auto& record : inventory.records) {
        if (!appendString(output, record.id, error) ||
            !appendString(output, record.family, error) ||
            !appendString(output, record.domain, error) ||
            !appendString(output, record.source, error) ||
            !appendString(output, record.reason, error) ||
            !appendString(output, record.principalSetId, error) ||
            !appendString(output, record.scopeDeltaBindingPrincipalSetId, error) ||
            !appendString(output, record.scopeDeltaBindingReason, error)) return {};
        appendU32(output, static_cast<std::uint32_t>(record.state));
        appendU32(output, static_cast<std::uint32_t>(record.scopeDeltaBindingState));
        appendU64(output, record.previousPrincipalCount);
        appendU64(output, record.currentPrincipalCount);
        if (record.values.size() > 64U) {
            error = "too many RIVET resource-meter values";
            return {};
        }
        appendU32(output, static_cast<std::uint32_t>(record.values.size()));
        for (const auto& [key, value] : record.values) {
            if (!appendString(output, key, error)) return {};
            appendU64(output, value);
        }
        if (record.deltas.size() > 64U) {
            error = "too many RIVET resource-meter deltas";
            return {};
        }
        appendU32(output, static_cast<std::uint32_t>(record.deltas.size()));
        for (const auto& delta : record.deltas) {
            if (!appendString(output, delta.key, error)) return {};
            appendU32(output, static_cast<std::uint32_t>(delta.state));
            appendU64(output, delta.previousValue);
            appendU64(output, delta.currentValue);
            appendU64(output, delta.magnitude);
        }
    }
    if (inventory.principalSets.size() > kResourceMeterMaximumPrincipalSets) {
        error = "too many RIVET resource-meter principal sets";
        return {};
    }
    for (const auto& set : inventory.principalSets) {
        if (!appendString(output, set.id, error) ||
            !appendString(output, set.cgroup, error) ||
            !appendString(output, set.source, error) ||
            !appendString(output, set.reason, error)) return {};
        appendU32(output, static_cast<std::uint32_t>(set.state));
        appendU64(output, set.omittedPrincipals);
        appendU64(output, set.unresolvedMembers);
        if (set.principals.size() > kResourceMeterMaximumPrincipalsPerSet) {
            error = "too many RIVET principals in principal set";
            return {};
        }
        appendU32(output, static_cast<std::uint32_t>(set.principals.size()));
        for (const auto& principal : set.principals) {
            appendI32(output, principal.pid);
            appendU64(output, principal.startTimeTicks);
            appendI32(output, principal.uid);
            if (!appendString(output, principal.processName, error) ||
                !appendString(output, principal.executable, error)) return {};
        }
    }
    return output;
}

bool decodeResourceMeterInventory(const Bytes& input, ResourceMeterInventory& inventory,
                                  std::string& error) {
    std::size_t offset = 0U;
    std::uint32_t schema = 0U;
    std::uint64_t sampledUnixMs = 0U;
    std::uint64_t previousSampledUnixMs = 0U;
    std::uint32_t deltaReady = 0U;
    std::uint32_t deltaBounded = 0U;
    std::uint32_t complete = 0U;
    std::uint32_t attributionComplete = 0U;
    std::uint32_t principalSetCount = 0U;
    std::uint32_t count = 0U;
    ResourceMeterInventory result;
    if (!readU32(input, offset, schema) ||
        !readU64(input, offset, sampledUnixMs) || sampledUnixMs == 0U ||
        sampledUnixMs > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        !readU64(input, offset, previousSampledUnixMs) ||
        previousSampledUnixMs > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) ||
        !readU64(input, offset, result.deltaWindowMs) ||
        !readU32(input, offset, deltaReady) || deltaReady > 1U ||
        !readU32(input, offset, deltaBounded) || deltaBounded > 1U ||
        !readU64(input, offset, result.deltaValuesCompared) ||
        !readU64(input, offset, result.resetOrWrapValues) ||
        !readU64(input, offset, result.gaugeChanges) ||
        !readU64(input, offset, result.deltaOmittedValues) ||
        !readU64(input, offset, result.omittedRecords) ||
        !readU64(input, offset, result.cgroupsConsidered) ||
        !readU64(input, offset, result.cgroupsSampled) ||
        !readU64(input, offset, result.interfacesConsidered) ||
        !readU64(input, offset, result.interfacesSampled) ||
        !readU64(input, offset, result.blockDevicesConsidered) ||
        !readU64(input, offset, result.blockDevicesSampled) ||
        !readU32(input, offset, complete) || complete > 1U ||
        !readU64(input, offset, result.omittedPrincipalSets) ||
        !readU32(input, offset, attributionComplete) || attributionComplete > 1U ||
        !readU32(input, offset, principalSetCount) || principalSetCount > kResourceMeterMaximumPrincipalSets ||
        !readU32(input, offset, count) || count > 1024U) {
        error = "invalid RIVET resource-meter inventory header";
        return false;
    }
    result.schemaVersion = schema;
    result.sampledUnixMs = static_cast<std::int64_t>(sampledUnixMs);
    result.previousSampledUnixMs = static_cast<std::int64_t>(previousSampledUnixMs);
    result.deltaWindowReady = deltaReady != 0U;
    result.deltaWindowBounded = deltaBounded != 0U;
    result.assessmentComplete = complete != 0U;
    result.attributionAssessmentComplete = attributionComplete != 0U;
    result.records.reserve(count);
    std::set<std::string> ids;
    for (std::uint32_t index = 0U; index < count; ++index) {
        ResourceMeterRecord record;
        std::uint32_t state = 0U;
        std::uint32_t bindingState = 0U;
        std::uint32_t valueCount = 0U;
        if (!readString(input, offset, record.id, 4096U, error) ||
            !readString(input, offset, record.family, 256U, error) ||
            !readString(input, offset, record.domain, 256U, error) ||
            !readString(input, offset, record.source, 4096U, error) ||
            !readString(input, offset, record.reason, 4096U, error) ||
            !readString(input, offset, record.principalSetId, 4096U, error) ||
            !readString(input, offset, record.scopeDeltaBindingPrincipalSetId, 4096U, error) ||
            !readString(input, offset, record.scopeDeltaBindingReason, 4096U, error) ||
            !readU32(input, offset, state) ||
            state > static_cast<std::uint32_t>(ResourceMeterCoverageState::Indeterminate) ||
            !readU32(input, offset, bindingState) ||
            bindingState > static_cast<std::uint32_t>(ResourceMeterScopeDeltaBindingState::NotComparable) ||
            !readU64(input, offset, record.previousPrincipalCount) ||
            !readU64(input, offset, record.currentPrincipalCount) ||
            !readU32(input, offset, valueCount) || valueCount > 64U) {
            if (error.empty()) error = "invalid RIVET resource-meter record";
            return false;
        }
        if (!ids.insert(record.id).second) {
            error = "duplicate RIVET resource-meter record identity";
            return false;
        }
        record.state = static_cast<ResourceMeterCoverageState>(state);
        record.scopeDeltaBindingState = static_cast<ResourceMeterScopeDeltaBindingState>(bindingState);
        for (std::uint32_t valueIndex = 0U; valueIndex < valueCount; ++valueIndex) {
            std::string key;
            std::uint64_t value = 0U;
            if (!readString(input, offset, key, 256U, error) || key.empty() ||
                !readU64(input, offset, value) ||
                !record.values.emplace(std::move(key), value).second) {
                if (error.empty()) error = "invalid or duplicate RIVET resource-meter value";
                return false;
            }
        }
        std::uint32_t deltaCount = 0U;
        if (!readU32(input, offset, deltaCount) || deltaCount > 64U) {
            error = "invalid RIVET resource-meter delta count";
            return false;
        }
        std::set<std::string> deltaKeys;
        for (std::uint32_t deltaIndex = 0U; deltaIndex < deltaCount; ++deltaIndex) {
            ResourceMeterValueDelta delta;
            std::uint32_t deltaState = 0U;
            if (!readString(input, offset, delta.key, 256U, error) || delta.key.empty() ||
                !readU32(input, offset, deltaState) ||
                deltaState > static_cast<std::uint32_t>(ResourceMeterDeltaState::NotComparable) ||
                !readU64(input, offset, delta.previousValue) ||
                !readU64(input, offset, delta.currentValue) ||
                !readU64(input, offset, delta.magnitude) ||
                !deltaKeys.insert(delta.key).second) {
                if (error.empty()) error = "invalid or duplicate RIVET resource-meter delta";
                return false;
            }
            delta.state = static_cast<ResourceMeterDeltaState>(deltaState);
            record.deltas.push_back(std::move(delta));
        }
        result.records.push_back(std::move(record));
    }
    result.principalSets.reserve(principalSetCount);
    std::set<std::string> principalSetIds;
    for (std::uint32_t setIndex = 0U; setIndex < principalSetCount; ++setIndex) {
        ResourceMeterPrincipalSet set;
        std::uint32_t state = 0U;
        std::uint32_t principalCount = 0U;
        if (!readString(input, offset, set.id, 4096U, error) || set.id.empty() ||
            !readString(input, offset, set.cgroup, 4096U, error) || set.cgroup.empty() ||
            !readString(input, offset, set.source, 4096U, error) || set.source.empty() ||
            !readString(input, offset, set.reason, 4096U, error) || set.reason.empty() ||
            !readU32(input, offset, state) ||
            state > static_cast<std::uint32_t>(ResourceMeterPrincipalSetState::Indeterminate) ||
            !readU64(input, offset, set.omittedPrincipals) ||
            !readU64(input, offset, set.unresolvedMembers) ||
            !readU32(input, offset, principalCount) ||
            principalCount > kResourceMeterMaximumPrincipalsPerSet ||
            !principalSetIds.insert(set.id).second) {
            if (error.empty()) error = "invalid RIVET resource-meter principal set";
            return false;
        }
        set.state = static_cast<ResourceMeterPrincipalSetState>(state);
        set.principals.reserve(principalCount);
        std::set<std::pair<int, std::uint64_t>> identities;
        for (std::uint32_t principalIndex = 0U; principalIndex < principalCount; ++principalIndex) {
            ResourceMeterPrincipal principal;
            if (!readI32(input, offset, principal.pid) || principal.pid <= 0 ||
                !readU64(input, offset, principal.startTimeTicks) || principal.startTimeTicks == 0U ||
                !readI32(input, offset, principal.uid) || principal.uid < 0 ||
                !readString(input, offset, principal.processName, 4096U, error) ||
                !readString(input, offset, principal.executable, 4096U, error) ||
                !identities.emplace(principal.pid, principal.startTimeTicks).second) {
                if (error.empty()) error = "invalid RIVET resource-meter principal identity";
                return false;
            }
            set.principals.push_back(std::move(principal));
        }
        result.principalSets.push_back(std::move(set));
    }
    if (offset != input.size()) {
        error = "trailing RIVET resource-meter inventory payload bytes";
        return false;
    }
    if (!validateResourceMeterInventory(result, error)) return false;
    inventory = std::move(result);
    return true;
}

SocketOwner socketOwnerFromProcess(const ProcessInfo& process,
                                   const std::map<int, ProcessInfo>& processes) {
    SocketOwner owner;
    owner.pid = process.pid;
    owner.startTimeTicks = process.startTimeTicks;
    owner.parentPid = process.parentPid;
    owner.uid = process.uid;
    owner.processName = process.name;
    owner.executable = process.exe;
    const auto parent = processes.find(process.parentPid);
    if (parent != processes.end()) {
        owner.parentName = parent->second.name;
        owner.parentExecutable = parent->second.exe;
    }
    owner.netNamespace = process.netNamespace;
    owner.cgroup = process.cgroup;
    return owner;
}

bool decodeNetworkSockets(const Bytes& input,
                          const std::map<int, ProcessInfo>& processes,
                          SocketSnapshot& sockets, std::string& error) {
    std::size_t offset = 0;
    std::uint32_t count = 0;
    if (!readU32(input, offset, count) || count > 1000000U) {
        error = "invalid network socket count";
        return false;
    }
    sockets.records.clear();
    sockets.records.reserve(count);
    sockets.attributed = 0;
    sockets.unattributed = 0;
    sockets.multiOwner = 0;
    for (std::uint32_t index = 0; index < count; ++index) {
        NetworkSocket record;
        std::uint32_t flags = 0;
        std::uint32_t ownerCount = 0;
        if (!readString(input, offset, record.protocol, 1024U * 1024U, error) ||
            !readString(input, offset, record.localEndpoint, 1024U * 1024U, error) ||
            !readString(input, offset, record.remoteEndpoint, 1024U * 1024U, error) ||
            !readString(input, offset, record.state, 1024U * 1024U, error) ||
            !readU64(input, offset, record.inode) ||
            !readI32(input, offset, record.socketUid) ||
            !readU32(input, offset, flags) || flags > 3U ||
            !readU32(input, offset, ownerCount) || ownerCount > 4096U) {
            if (error.empty()) error = "invalid network socket record";
            return false;
        }
        record.listening = (flags & 1U) != 0U;
        record.connected = (flags & 2U) != 0U;
        record.owners.reserve(ownerCount);
        std::set<int> ownerPids;
        for (std::uint32_t ownerIndex = 0; ownerIndex < ownerCount; ++ownerIndex) {
            int ownerPid = -1;
            if (!readI32(input, offset, ownerPid) || ownerPid <= 0 ||
                !ownerPids.insert(ownerPid).second) {
                error = "invalid or duplicate socket owner PID";
                return false;
            }
            const auto process = processes.find(ownerPid);
            if (process == processes.end()) {
                error = "socket owner PID is absent from process inventory";
                return false;
            }
            record.owners.push_back(socketOwnerFromProcess(process->second, processes));
        }
        if (record.owners.empty()) ++sockets.unattributed;
        else {
            ++sockets.attributed;
            if (record.owners.size() > 1U) ++sockets.multiOwner;
        }
        sockets.records.push_back(std::move(record));
    }
    if (offset != input.size()) { error = "trailing network socket payload bytes"; return false; }
    return true;
}

Bytes encodeSet(const std::set<std::string>& values, std::string& error) {
    Bytes output;
    appendU32(output, static_cast<std::uint32_t>(values.size()));
    for (const auto& value : values) if (!appendString(output, value, error)) return {};
    return output;
}

bool decodeSet(const Bytes& input, std::set<std::string>& values, std::string& error) {
    std::size_t offset = 0;
    std::uint32_t count = 0;
    if (!readU32(input, offset, count) || count > 1000000U) { error = "invalid set count"; return false; }
    values.clear();
    for (std::uint32_t index = 0; index < count; ++index) {
        std::string value;
        if (!readString(input, offset, value, 1024U * 1024U, error)) return false;
        if (!values.insert(value).second) { error = "duplicate set entry"; return false; }
    }
    if (offset != input.size()) { error = "trailing set payload bytes"; return false; }
    return true;
}

Bytes encodeMap(const std::map<std::string, std::string>& values, std::string& error) {
    Bytes output;
    appendU32(output, static_cast<std::uint32_t>(values.size()));
    for (const auto& [key, value] : values) {
        if (!appendString(output, key, error) || !appendString(output, value, error)) return {};
    }
    return output;
}

bool decodeMap(const Bytes& input, std::map<std::string, std::string>& values, std::string& error) {
    std::size_t offset = 0;
    std::uint32_t count = 0;
    if (!readU32(input, offset, count) || count > 1000000U) { error = "invalid map count"; return false; }
    values.clear();
    for (std::uint32_t index = 0; index < count; ++index) {
        std::string key;
        std::string value;
        if (!readString(input, offset, key, 1024U * 1024U, error) ||
            !readString(input, offset, value, 1024U * 1024U, error)) return false;
        if (!values.emplace(std::move(key), std::move(value)).second) {
            error = "duplicate map key";
            return false;
        }
    }
    if (offset != input.size()) { error = "trailing map payload bytes"; return false; }
    return true;
}

constexpr std::uint32_t kCollectorFragmentFlag = 0x80000000U;
constexpr std::uint32_t kCollectorFragmentOffsetMask = 0x7fffffffU;

bool sendPacket(int descriptor, const Bytes& packet, std::string& error) {
    ssize_t sent = -1;
    do {
        sent = ::send(descriptor, packet.data(), packet.size(), MSG_NOSIGNAL);
    } while (sent < 0 && errno == EINTR);
    if (sent < 0 || static_cast<std::size_t>(sent) != packet.size()) {
        error = std::string("collector send failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

bool receivePacket(int descriptor, Bytes& packet, std::string& error) {
    packet.assign(kCollectorFrameHeaderBytes + kCollectorPacketPayloadBytes + 1U, 0U);
    iovec vector{};
    vector.iov_base = packet.data();
    vector.iov_len = packet.size();
    msghdr message{};
    message.msg_iov = &vector;
    message.msg_iovlen = 1;
    ssize_t received = -1;
    do {
        message.msg_flags = 0;
        received = ::recvmsg(descriptor, &message, 0);
    } while (received < 0 && errno == EINTR);
    if (received < 0) {
        error = std::string("collector receive failed: ") + std::strerror(errno);
        return false;
    }
    if (received == 0) {
        error = "collector peer closed connection";
        return false;
    }
    if ((message.msg_flags & MSG_TRUNC) != 0) {
        error = "collector transport packet exceeds packet limit";
        return false;
    }
    packet.resize(static_cast<std::size_t>(received));
    return true;
}

bool parseTransportHeader(const Bytes& packet, std::uint16_t& rawType,
                          std::uint64_t& sequence, std::uint32_t& totalLength,
                          std::uint32_t& flags, std::string& error) {
    if (packet.size() < kCollectorFrameHeaderBytes) {
        error = "collector transport packet is truncated";
        return false;
    }
    std::size_t offset = 0;
    std::uint32_t magic = 0;
    if (!readU32(packet, offset, magic) || magic != kCollectorProtocolMagic) {
        error = "collector frame has invalid magic";
        return false;
    }
    const std::uint16_t version = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(packet[offset]) << 8U) | packet[offset + 1U]);
    offset += 2U;
    if (version != kCollectorProtocolVersion) {
        error = "unsupported collector protocol version";
        return false;
    }
    rawType = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(packet[offset]) << 8U) | packet[offset + 1U]);
    offset += 2U;
    if (!readU64(packet, offset, sequence) || !readU32(packet, offset, totalLength) ||
        !readU32(packet, offset, flags)) {
        error = "collector frame header is truncated";
        return false;
    }
    return true;
}

bool decodeMessageType(std::uint16_t rawType, CollectorMessageType& type,
                       std::string& error) {
    switch (rawType) {
        case 1: type = CollectorMessageType::PingRequest; break;
        case 2: type = CollectorMessageType::SnapshotRequest; break;
        case 3: type = CollectorMessageType::ProcessEventsRequest; break;
        case 4: type = CollectorMessageType::NetworkEventsRequest; break;
        case 5: type = CollectorMessageType::WatchLeaseRequest; break;
        case 101: type = CollectorMessageType::PongResponse; break;
        case 102: type = CollectorMessageType::SnapshotResponse; break;
        case 103: type = CollectorMessageType::ProcessEventsResponse; break;
        case 104: type = CollectorMessageType::NetworkEventsResponse; break;
        case 105: type = CollectorMessageType::WatchLeaseResponse; break;
        case 199: type = CollectorMessageType::ErrorResponse; break;
        default:
            error = "collector frame has unknown message type";
            return false;
    }
    return true;
}

bool sendFramePackets(int descriptor, const CollectorFrame& frame,
                      std::size_t maxFrameBytes, std::string& error) {
    if (frame.payload.size() > maxFrameBytes ||
        frame.payload.size() > static_cast<std::size_t>(kCollectorFragmentOffsetMask)) {
        error = "collector payload exceeds frame limit";
        return false;
    }
    if (frame.payload.size() <= kCollectorPacketPayloadBytes) {
        const auto encoded = encodeCollectorFrame(frame, maxFrameBytes, error);
        return (!encoded.empty() || frame.payload.empty()) && sendPacket(descriptor, encoded, error);
    }

    const auto type = static_cast<std::uint16_t>(frame.type);
    const auto total = static_cast<std::uint32_t>(frame.payload.size());
    std::size_t offset = 0;
    while (offset < frame.payload.size()) {
        const std::size_t count = std::min(kCollectorPacketPayloadBytes,
                                           frame.payload.size() - offset);
        Bytes packet;
        packet.reserve(kCollectorFrameHeaderBytes + count);
        appendU32(packet, kCollectorProtocolMagic);
        packet.push_back(static_cast<unsigned char>((kCollectorProtocolVersion >> 8U) & 0xffU));
        packet.push_back(static_cast<unsigned char>(kCollectorProtocolVersion & 0xffU));
        packet.push_back(static_cast<unsigned char>((type >> 8U) & 0xffU));
        packet.push_back(static_cast<unsigned char>(type & 0xffU));
        appendU64(packet, frame.sequence);
        appendU32(packet, total);
        appendU32(packet, kCollectorFragmentFlag | static_cast<std::uint32_t>(offset));
        packet.insert(packet.end(), frame.payload.begin() + static_cast<std::ptrdiff_t>(offset),
                      frame.payload.begin() + static_cast<std::ptrdiff_t>(offset + count));
        if (!sendPacket(descriptor, packet, error)) return false;
        offset += count;
    }
    return true;
}

bool receiveFramePackets(int descriptor, std::size_t maxFrameBytes,
                         CollectorFrame& frame, std::string& error) {
    Bytes packet;
    if (!receivePacket(descriptor, packet, error)) return false;

    std::uint16_t rawType = 0;
    std::uint64_t sequence = 0;
    std::uint32_t totalLength = 0;
    std::uint32_t flags = 0;
    if (!parseTransportHeader(packet, rawType, sequence, totalLength, flags, error)) return false;
    if (totalLength > maxFrameBytes) {
        error = "collector payload exceeds configured frame limit";
        return false;
    }
    CollectorMessageType type{};
    if (!decodeMessageType(rawType, type, error)) return false;

    if (flags == 0U) {
        const std::size_t bodyLength = packet.size() - kCollectorFrameHeaderBytes;
        if (bodyLength != totalLength) {
            error = "collector frame length is invalid";
            return false;
        }
        frame.type = type;
        frame.sequence = sequence;
        frame.payload.assign(reinterpret_cast<const char*>(packet.data() + kCollectorFrameHeaderBytes),
                             bodyLength);
        return true;
    }
    if ((flags & kCollectorFragmentFlag) == 0U || totalLength == 0U) {
        error = "collector frame uses unsupported flags";
        return false;
    }

    frame.type = type;
    frame.sequence = sequence;
    frame.payload.clear();
    frame.payload.reserve(totalLength);
    std::size_t expectedOffset = 0;

    for (;;) {
        std::uint16_t fragmentRawType = 0;
        std::uint64_t fragmentSequence = 0;
        std::uint32_t fragmentTotal = 0;
        std::uint32_t fragmentFlags = 0;
        if (!parseTransportHeader(packet, fragmentRawType, fragmentSequence,
                                  fragmentTotal, fragmentFlags, error)) return false;
        if (fragmentRawType != rawType || fragmentSequence != sequence ||
            fragmentTotal != totalLength ||
            (fragmentFlags & kCollectorFragmentFlag) == 0U) {
            error = "collector fragment metadata does not match logical frame";
            return false;
        }
        const std::size_t chunkLength = packet.size() - kCollectorFrameHeaderBytes;
        const std::uint32_t chunkOffset = fragmentFlags & kCollectorFragmentOffsetMask;
        if (chunkLength == 0U || chunkLength > kCollectorPacketPayloadBytes ||
            chunkOffset != expectedOffset || expectedOffset + chunkLength > totalLength ||
            (expectedOffset + chunkLength < totalLength &&
             chunkLength != kCollectorPacketPayloadBytes)) {
            error = "collector fragment sequence is invalid";
            return false;
        }
        frame.payload.append(
            reinterpret_cast<const char*>(packet.data() + kCollectorFrameHeaderBytes), chunkLength);
        expectedOffset += chunkLength;
        if (expectedOffset == totalLength) return true;
        if (!receivePacket(descriptor, packet, error)) return false;
    }
}

bool setIoTimeout(int descriptor, int milliseconds, std::string& error) {
    timeval timeout{};
    timeout.tv_sec = milliseconds / 1000;
    timeout.tv_usec = (milliseconds % 1000) * 1000;
    if (::setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
        ::setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
        error = std::string("socket timeout configuration failed: ") + std::strerror(errno);
        return false;
    }
    return true;
}

bool setSocketPath(sockaddr_un& address, const std::string& path, std::string& error) {
    if (path.empty() || path.size() >= sizeof(address.sun_path)) {
        error = "collector socket path is empty or too long";
        return false;
    }
    std::memset(&address, 0, sizeof(address));
    address.sun_family = AF_UNIX;
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1U);
    return true;
}

bool parseEnvironmentInteger(const char* name, long long& value, std::string& error) {
    const char* text = std::getenv(name);
    if (text == nullptr || *text == '\0') return false;
    const char* end = text + std::strlen(text);
    const auto parsed = std::from_chars(text, end, value);
    if (parsed.ec != std::errc{} || parsed.ptr != end || value < 0) {
        error = std::string("invalid systemd activation environment variable ") + name;
        return false;
    }
    return true;
}

bool acquireSystemdListener(const std::string& expectedPath, int& listener,
                            bool& inherited, std::string& error) {
    listener = -1;
    inherited = false;
    const char* fdsText = std::getenv("LISTEN_FDS");
    const char* pidText = std::getenv("LISTEN_PID");
    if ((fdsText == nullptr || *fdsText == '\0') &&
        (pidText == nullptr || *pidText == '\0')) return true;
    if (fdsText == nullptr || *fdsText == '\0' || pidText == nullptr || *pidText == '\0') {
        error = "incomplete systemd socket-activation environment";
        return false;
    }

    long long activationPid = 0;
    long long descriptorCount = 0;
    if (!parseEnvironmentInteger("LISTEN_PID", activationPid, error) ||
        !parseEnvironmentInteger("LISTEN_FDS", descriptorCount, error)) return false;
    if (activationPid != static_cast<long long>(::getpid())) return true;
    if (descriptorCount != 1) {
        error = "rescue-collector requires exactly one systemd-activated socket";
        return false;
    }

    constexpr int kSystemdListenFd = 3;
    int socketType = 0;
    socklen_t optionLength = sizeof(socketType);
    if (::getsockopt(kSystemdListenFd, SOL_SOCKET, SO_TYPE,
                     &socketType, &optionLength) != 0 || socketType != SOCK_SEQPACKET) {
        error = "systemd-activated descriptor is not a Unix SOCK_SEQPACKET socket";
        return false;
    }
    int accepting = 0;
    optionLength = sizeof(accepting);
    if (::getsockopt(kSystemdListenFd, SOL_SOCKET, SO_ACCEPTCONN,
                     &accepting, &optionLength) != 0 || accepting == 0) {
        error = "systemd-activated descriptor is not a listening socket";
        return false;
    }
    sockaddr_un address{};
    socklen_t addressLength = sizeof(address);
    if (::getsockname(kSystemdListenFd, reinterpret_cast<sockaddr*>(&address),
                      &addressLength) != 0 || address.sun_family != AF_UNIX) {
        error = "systemd-activated descriptor is not bound to a Unix socket";
        return false;
    }
    const std::size_t pathLength = ::strnlen(address.sun_path, sizeof(address.sun_path));
    if (pathLength == 0U || pathLength == sizeof(address.sun_path) ||
        std::string(address.sun_path, pathLength) != expectedPath) {
        error = "systemd-activated socket path does not match configured collector socket";
        return false;
    }

    (void)::unsetenv("LISTEN_PID");
    (void)::unsetenv("LISTEN_FDS");
    (void)::unsetenv("LISTEN_FDNAMES");
    listener = kSystemdListenFd;
    inherited = true;
    return true;
}

bool peerCredentials(int descriptor, int& pid, int& uid, int& gid, std::string& error) {
#ifdef SO_PEERCRED
    struct ucred credentials{};
    socklen_t length = sizeof(credentials);
    if (::getsockopt(descriptor, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0) {
        error = std::string("SO_PEERCRED failed: ") + std::strerror(errno);
        return false;
    }
    if (credentials.pid < 0 ||
        static_cast<std::uintmax_t>(credentials.pid) >
            static_cast<std::uintmax_t>(std::numeric_limits<int>::max()) ||
        static_cast<std::uintmax_t>(credentials.uid) >
            static_cast<std::uintmax_t>(std::numeric_limits<int>::max()) ||
        static_cast<std::uintmax_t>(credentials.gid) >
            static_cast<std::uintmax_t>(std::numeric_limits<int>::max())) {
        error = "SO_PEERCRED value exceeds Rescue integer range";
        return false;
    }
    pid = static_cast<int>(credentials.pid);
    uid = static_cast<int>(credentials.uid);
    gid = static_cast<int>(credentials.gid);
    return true;
#else
    (void)descriptor; (void)pid; (void)uid; (void)gid;
    error = "SO_PEERCRED is unavailable on this platform";
    return false;
#endif
}

std::int64_t unixMilliseconds() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace

bool sendCollectorFrame(int descriptor, const CollectorFrame& frame,
                        std::size_t maxFrameBytes, std::string& error) {
    return sendFramePackets(descriptor, frame, maxFrameBytes, error);
}

bool receiveCollectorFrame(int descriptor, std::size_t maxFrameBytes,
                           CollectorFrame& frame, std::string& error) {
    return receiveFramePackets(descriptor, maxFrameBytes, frame, error);
}

std::vector<unsigned char> encodeCollectorFrame(const CollectorFrame& frame,
                                                std::size_t maxFrameBytes,
                                                std::string& error) {
    if (frame.payload.size() > maxFrameBytes ||
        frame.payload.size() > static_cast<std::size_t>(std::numeric_limits<std::uint32_t>::max())) {
        error = "collector payload exceeds frame limit";
        return {};
    }
    Bytes output;
    output.reserve(kCollectorFrameHeaderBytes + frame.payload.size());
    appendU32(output, kCollectorProtocolMagic);
    output.push_back(static_cast<unsigned char>((kCollectorProtocolVersion >> 8U) & 0xffU));
    output.push_back(static_cast<unsigned char>(kCollectorProtocolVersion & 0xffU));
    const auto type = static_cast<std::uint16_t>(frame.type);
    output.push_back(static_cast<unsigned char>((type >> 8U) & 0xffU));
    output.push_back(static_cast<unsigned char>(type & 0xffU));
    appendU64(output, frame.sequence);
    appendU32(output, static_cast<std::uint32_t>(frame.payload.size()));
    appendU32(output, 0U);
    output.insert(output.end(), frame.payload.begin(), frame.payload.end());
    return output;
}

bool decodeCollectorFrame(const unsigned char* data, std::size_t size,
                          std::size_t maxFrameBytes, CollectorFrame& frame,
                          std::string& error) {
    if (size < kCollectorFrameHeaderBytes) { error = "collector frame is truncated"; return false; }
    Bytes input(data, data + size);
    std::size_t offset = 0;
    std::uint32_t magic = 0;
    std::uint32_t payloadLength = 0;
    std::uint32_t flags = 0;
    std::uint64_t sequence = 0;
    if (!readU32(input, offset, magic) || magic != kCollectorProtocolMagic) {
        error = "collector frame has invalid magic";
        return false;
    }
    const std::uint16_t version = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(input[offset]) << 8U) | input[offset + 1U]);
    offset += 2U;
    if (version != kCollectorProtocolVersion) { error = "unsupported collector protocol version"; return false; }
    const std::uint16_t rawType = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(input[offset]) << 8U) | input[offset + 1U]);
    offset += 2U;
    if (!readU64(input, offset, sequence) || !readU32(input, offset, payloadLength) ||
        !readU32(input, offset, flags)) {
        error = "collector frame header is truncated";
        return false;
    }
    if (flags != 0U) { error = "collector frame uses unsupported flags"; return false; }
    if (payloadLength > maxFrameBytes || size != kCollectorFrameHeaderBytes + payloadLength) {
        error = "collector frame length is invalid";
        return false;
    }
    switch (rawType) {
        case 1: frame.type = CollectorMessageType::PingRequest; break;
        case 2: frame.type = CollectorMessageType::SnapshotRequest; break;
        case 3: frame.type = CollectorMessageType::ProcessEventsRequest; break;
        case 4: frame.type = CollectorMessageType::NetworkEventsRequest; break;
        case 5: frame.type = CollectorMessageType::WatchLeaseRequest; break;
        case 101: frame.type = CollectorMessageType::PongResponse; break;
        case 102: frame.type = CollectorMessageType::SnapshotResponse; break;
        case 103: frame.type = CollectorMessageType::ProcessEventsResponse; break;
        case 104: frame.type = CollectorMessageType::NetworkEventsResponse; break;
        case 105: frame.type = CollectorMessageType::WatchLeaseResponse; break;
        case 199: frame.type = CollectorMessageType::ErrorResponse; break;
        default: error = "collector frame has unknown message type"; return false;
    }
    frame.sequence = sequence;
    frame.payload.assign(reinterpret_cast<const char*>(data + kCollectorFrameHeaderBytes), payloadLength);
    return true;
}

bool collectorPongFromJson(const std::string& json, CollectorPong& pong,
                           std::size_t maxBytes, std::string& error) {
    if (json.size() > maxBytes) {
        error = "collector Pong exceeds configured byte bound";
        return false;
    }
    FixedJsonParser parser(json);
    std::string status;
    std::uint64_t protocol = 0U;
    std::uint64_t snapshotSchema = 0U;
    std::string sessionId;
    std::int64_t startedUnixMs = 0;
    bool processEvents = false;
    bool networkEvents = false;
    bool networkKernel = false;
    const bool parsed =
        parser.literal("{\"status\":") && parser.string(status) &&
        parser.literal(",\"protocol\":") && parser.unsignedInteger(protocol) &&
        parser.literal(",\"snapshot_schema\":") && parser.unsignedInteger(snapshotSchema) &&
        parser.literal(",\"session_id\":") && parser.string(sessionId) &&
        parser.literal(",\"started_unix_ms\":") && parser.signedInteger(startedUnixMs) &&
        parser.literal(",\"process_events\":") && parser.boolean(processEvents) &&
        parser.literal(",\"network_events\":") && parser.boolean(networkEvents) &&
        parser.literal(",\"network_kernel\":") && parser.boolean(networkKernel) &&
        parser.literal("}") && parser.finished();
    if (!parsed) {
        error = "collector Pong JSON does not match contract";
        return false;
    }
    if (status != "ok" || protocol > std::numeric_limits<std::uint32_t>::max() ||
        snapshotSchema > std::numeric_limits<std::uint32_t>::max() ||
        sessionId.size() != 36U || startedUnixMs <= 0) {
        error = "collector Pong contains invalid scalar values";
        return false;
    }
    CollectorPong result;
    result.status = std::move(status);
    result.protocolVersion = static_cast<std::uint32_t>(protocol);
    result.snapshotSchemaVersion = static_cast<std::uint32_t>(snapshotSchema);
    result.sessionId = std::move(sessionId);
    result.startedUnixMs = startedUnixMs;
    result.processEvents = processEvents;
    result.networkEvents = networkEvents;
    result.networkKernel = networkKernel;
    pong = std::move(result);
    return true;
}

std::string collectorSnapshotToJson(const CollectorSnapshot& snapshot) {
    std::string error;
    const std::string processes = base64Encode(encodeProcesses(snapshot.processes, error));
    const std::string memoryMaps = base64Encode(
        encodeMemoryMaps(snapshot.memoryMaps, snapshot.processes, error));
    const std::string listeners = base64Encode(encodeSet(snapshot.sockets.listeners, error));
    const std::string remotes = base64Encode(encodeSet(snapshot.sockets.remotes, error));
    const std::string networkSockets = base64Encode(encodeNetworkSockets(snapshot.sockets, error));
    const std::string modules = base64Encode(encodeSet(snapshot.modules, error));
    const std::string mounts = base64Encode(encodeSet(snapshot.mounts, error));
    const std::string hashes = base64Encode(encodeMap(snapshot.criticalHashes, error));
    const std::string sysctls = base64Encode(encodeMap(snapshot.sysctls, error));
    const std::string persistenceEntries = base64Encode(encodeMap(snapshot.persistence.entries, error));
    const std::string packageIntegrity = base64Encode(encodeMap(snapshot.persistence.packageIntegrity, error));
    const std::string persistenceSurfaceCoverage =
        base64Encode(encodePersistenceSurfaceCoverage(snapshot.persistence.surfaceCoverage, error));
    const std::string resourceMeters =
        base64Encode(encodeResourceMeterInventory(snapshot.resourceMeters, error));
    if (!error.empty()) return {};
    std::ostringstream output;
    output << "{\"schema_version\":" << snapshot.schemaVersion
           << ",\"collector_sequence\":" << snapshot.collectorSequence
           << ",\"captured_unix_ms\":" << snapshot.capturedUnixMs
           << ",\"collector_pid\":" << snapshot.collectorPid
           << ",\"collector_uid\":" << snapshot.collectorUid
           << ",\"collector_session_id\":\"" << jsonEscape(snapshot.collectorSessionId)
           << "\",\"collector_started_unix_ms\":" << snapshot.collectorStartedUnixMs
           << ",\"collector_uptime_ms\":" << snapshot.collectorUptimeMs
           << ",\"collector_requests_served\":" << snapshot.collectorRequestsServed
           << ",\"collector_response_failures\":" << snapshot.collectorResponseFailures
           << ",\"process_event_available\":" << (snapshot.processEventAvailable ? "true" : "false")
           << ",\"process_event_subscribed\":" << (snapshot.processEventSubscribed ? "true" : "false")
           << ",\"process_event_sequence\":" << snapshot.processEventSequence
           << ",\"process_event_subscription_boot_ticks\":" << snapshot.processEventSubscriptionBootTicks
           << ",\"process_event_dropped\":" << snapshot.processEventDropped
           << ",\"process_event_kernel_sequence_gaps\":" << snapshot.processEventKernelSequenceGaps
           << ",\"process_event_socket_drops\":" << snapshot.processEventSocketDrops
           << ",\"process_event_ring_evictions\":" << snapshot.processEventRingEvictions
           << ",\"process_event_overruns\":" << snapshot.processEventOverruns
           << ",\"process_event_receive_buffer_bytes\":" << snapshot.processEventReceiveBufferBytes
           << ",\"processes_b64\":\"" << jsonEscape(processes)
           << "\",\"memory_maps_b64\":\"" << jsonEscape(memoryMaps)
           << "\",\"memory_maps_available\":" << (snapshot.memoryMaps.available ? "true" : "false")
           << ",\"memory_maps_truncated\":" << (snapshot.memoryMaps.truncated ? "true" : "false")
           << ",\"memory_maps_backend\":\"" << jsonEscape(snapshot.memoryMaps.backend)
           << "\",\"memory_processes_considered\":" << snapshot.memoryMaps.processesConsidered
           << ",\"memory_processes_scanned\":" << snapshot.memoryMaps.processesScanned
           << ",\"memory_unreadable_processes\":" << snapshot.memoryMaps.unreadableProcesses
           << ",\"memory_skipped_processes\":" << snapshot.memoryMaps.skippedProcesses
           << ",\"memory_lines_scanned\":" << snapshot.memoryMaps.linesScanned
           << ",\"memory_malformed_lines\":" << snapshot.memoryMaps.malformedLines
           << ",\"memory_oversized_lines\":" << snapshot.memoryMaps.oversizedLines
           << ",\"memory_executable_mappings\":" << snapshot.memoryMaps.executableMappings
           << ",\"memory_records_truncated\":" << snapshot.memoryMaps.recordsTruncated
           << ",\"memory_processes_truncated\":" << snapshot.memoryMaps.processesTruncated
           << ",\"memory_anonymous_executable\":" << snapshot.memoryMaps.anonymousExecutableMappings
           << ",\"memory_memfd_executable\":" << snapshot.memoryMaps.memfdExecutableMappings
           << ",\"memory_deleted_executable\":" << snapshot.memoryMaps.deletedExecutableMappings
           << ",\"memory_writable_executable\":" << snapshot.memoryMaps.writableExecutableMappings
           << ",\"memory_special_executable\":" << snapshot.memoryMaps.specialExecutableMappings
           << ",\"listeners_b64\":\"" << jsonEscape(listeners)
           << "\",\"remotes_b64\":\"" << jsonEscape(remotes)
           << "\",\"network_sockets_b64\":\"" << jsonEscape(networkSockets)
           << "\",\"established\":" << snapshot.sockets.established
           << ",\"attributed\":" << snapshot.sockets.attributed
           << ",\"unattributed\":" << snapshot.sockets.unattributed
           << ",\"multi_owner\":" << snapshot.sockets.multiOwner
           << ",\"modules_b64\":\"" << jsonEscape(modules)
           << "\",\"mounts_b64\":\"" << jsonEscape(mounts)
           << "\",\"critical_hashes_b64\":\"" << jsonEscape(hashes)
           << "\",\"sysctls_b64\":\"" << jsonEscape(sysctls)
           << "\",\"persistence_entries_b64\":\"" << jsonEscape(persistenceEntries)
           << "\",\"package_integrity_b64\":\"" << jsonEscape(packageIntegrity)
           << "\",\"persistence_surface_coverage_b64\":\"" << jsonEscape(persistenceSurfaceCoverage)
           << "\",\"persistence_surface_coverage_omitted\":"
           << snapshot.persistence.surfaceCoverageOmitted
           << ",\"persistence_scanned\":" << snapshot.persistence.scannedEntries
           << ",\"persistence_truncated\":" << snapshot.persistence.truncatedEntries
           << ",\"package_metadata_lines\":" << snapshot.persistence.packageMetadataLines
           << ",\"package_files_checked\":" << snapshot.persistence.packageFilesChecked
           << ",\"package_mismatches\":" << snapshot.persistence.packageMismatches
           << ",\"package_missing\":" << snapshot.persistence.packageMissing
           << ",\"package_backend\":\"" << jsonEscape(snapshot.persistence.packageBackend)
           << "\",\"resource_meters_b64\":\"" << jsonEscape(resourceMeters)
           << "\",\"kernel_taint\":" << snapshot.kernelTaint << '}';
    return output.str();
}

bool collectorSnapshotFromJson(const std::string& json, CollectorSnapshot& snapshot,
                               std::size_t maxBytes, std::string& error) {
    if (json.size() > maxBytes) { error = "collector JSON exceeds configured limit"; return false; }
    FixedJsonParser parser(json);
    std::uint64_t schema = 0;
    std::uint64_t sequence = 0;
    std::int64_t captured = 0;
    std::int64_t pid = 0;
    std::int64_t uid = 0;
    std::string collectorSessionId;
    std::int64_t collectorStartedUnixMs = 0;
    std::uint64_t collectorUptimeMs = 0;
    std::uint64_t collectorRequestsServed = 0;
    std::uint64_t collectorResponseFailures = 0;
    bool processEventAvailable = false;
    bool processEventSubscribed = false;
    std::uint64_t processEventSequence = 0;
    std::uint64_t processEventSubscriptionBootTicks = 0;
    std::uint64_t processEventDropped = 0;
    std::uint64_t processEventKernelSequenceGaps = 0;
    std::uint64_t processEventSocketDrops = 0;
    std::uint64_t processEventRingEvictions = 0;
    std::uint64_t processEventOverruns = 0;
    std::uint64_t processEventReceiveBufferBytes = 0;
    bool memoryMapsAvailable = false;
    bool memoryMapsTruncated = false;
    std::string memoryMapsBackend;
    std::uint64_t memoryProcessesConsidered = 0;
    std::uint64_t memoryProcessesScanned = 0;
    std::uint64_t memoryUnreadableProcesses = 0;
    std::uint64_t memorySkippedProcesses = 0;
    std::uint64_t memoryLinesScanned = 0;
    std::uint64_t memoryMalformedLines = 0;
    std::uint64_t memoryOversizedLines = 0;
    std::uint64_t memoryExecutableMappings = 0;
    std::uint64_t memoryRecordsTruncated = 0;
    std::uint64_t memoryProcessesTruncated = 0;
    std::uint64_t memoryAnonymousExecutable = 0;
    std::uint64_t memoryMemfdExecutable = 0;
    std::uint64_t memoryDeletedExecutable = 0;
    std::uint64_t memoryWritableExecutable = 0;
    std::uint64_t memorySpecialExecutable = 0;
    std::int64_t established = 0;
    std::int64_t attributed = 0;
    std::int64_t unattributed = 0;
    std::int64_t multiOwner = 0;
    std::uint64_t persistenceSurfaceCoverageOmitted = 0;
    std::uint64_t persistenceScanned = 0;
    std::uint64_t persistenceTruncated = 0;
    std::uint64_t packageMetadataLines = 0;
    std::uint64_t packageFilesChecked = 0;
    std::uint64_t packageMismatches = 0;
    std::uint64_t packageMissing = 0;
    std::int64_t taint = 0;
    std::string processesText, memoryMapsText, listenersText, remotesText, networkSocketsText;
    std::string modulesText, mountsText, hashesText, sysctlsText;
    std::string persistenceEntriesText, packageIntegrityText, persistenceSurfaceCoverageText,
                resourceMetersText, packageBackend;
    const bool parsed = parser.literal("{\"schema_version\":") && parser.unsignedInteger(schema) &&
        parser.literal(",\"collector_sequence\":") && parser.unsignedInteger(sequence) &&
        parser.literal(",\"captured_unix_ms\":") && parser.signedInteger(captured) &&
        parser.literal(",\"collector_pid\":") && parser.signedInteger(pid) &&
        parser.literal(",\"collector_uid\":") && parser.signedInteger(uid) &&
        parser.literal(",\"collector_session_id\":") && parser.string(collectorSessionId) &&
        parser.literal(",\"collector_started_unix_ms\":") && parser.signedInteger(collectorStartedUnixMs) &&
        parser.literal(",\"collector_uptime_ms\":") && parser.unsignedInteger(collectorUptimeMs) &&
        parser.literal(",\"collector_requests_served\":") && parser.unsignedInteger(collectorRequestsServed) &&
        parser.literal(",\"collector_response_failures\":") && parser.unsignedInteger(collectorResponseFailures) &&
        parser.literal(",\"process_event_available\":") && parser.boolean(processEventAvailable) &&
        parser.literal(",\"process_event_subscribed\":") && parser.boolean(processEventSubscribed) &&
        parser.literal(",\"process_event_sequence\":") && parser.unsignedInteger(processEventSequence) &&
        parser.literal(",\"process_event_subscription_boot_ticks\":") && parser.unsignedInteger(processEventSubscriptionBootTicks) &&
        parser.literal(",\"process_event_dropped\":") && parser.unsignedInteger(processEventDropped) &&
        parser.literal(",\"process_event_kernel_sequence_gaps\":") && parser.unsignedInteger(processEventKernelSequenceGaps) &&
        parser.literal(",\"process_event_socket_drops\":") && parser.unsignedInteger(processEventSocketDrops) &&
        parser.literal(",\"process_event_ring_evictions\":") && parser.unsignedInteger(processEventRingEvictions) &&
        parser.literal(",\"process_event_overruns\":") && parser.unsignedInteger(processEventOverruns) &&
        parser.literal(",\"process_event_receive_buffer_bytes\":") && parser.unsignedInteger(processEventReceiveBufferBytes) &&
        parser.literal(",\"processes_b64\":") && parser.string(processesText) &&
        parser.literal(",\"memory_maps_b64\":") && parser.string(memoryMapsText) &&
        parser.literal(",\"memory_maps_available\":") && parser.boolean(memoryMapsAvailable) &&
        parser.literal(",\"memory_maps_truncated\":") && parser.boolean(memoryMapsTruncated) &&
        parser.literal(",\"memory_maps_backend\":") && parser.string(memoryMapsBackend) &&
        parser.literal(",\"memory_processes_considered\":") && parser.unsignedInteger(memoryProcessesConsidered) &&
        parser.literal(",\"memory_processes_scanned\":") && parser.unsignedInteger(memoryProcessesScanned) &&
        parser.literal(",\"memory_unreadable_processes\":") && parser.unsignedInteger(memoryUnreadableProcesses) &&
        parser.literal(",\"memory_skipped_processes\":") && parser.unsignedInteger(memorySkippedProcesses) &&
        parser.literal(",\"memory_lines_scanned\":") && parser.unsignedInteger(memoryLinesScanned) &&
        parser.literal(",\"memory_malformed_lines\":") && parser.unsignedInteger(memoryMalformedLines) &&
        parser.literal(",\"memory_oversized_lines\":") && parser.unsignedInteger(memoryOversizedLines) &&
        parser.literal(",\"memory_executable_mappings\":") && parser.unsignedInteger(memoryExecutableMappings) &&
        parser.literal(",\"memory_records_truncated\":") && parser.unsignedInteger(memoryRecordsTruncated) &&
        parser.literal(",\"memory_processes_truncated\":") && parser.unsignedInteger(memoryProcessesTruncated) &&
        parser.literal(",\"memory_anonymous_executable\":") && parser.unsignedInteger(memoryAnonymousExecutable) &&
        parser.literal(",\"memory_memfd_executable\":") && parser.unsignedInteger(memoryMemfdExecutable) &&
        parser.literal(",\"memory_deleted_executable\":") && parser.unsignedInteger(memoryDeletedExecutable) &&
        parser.literal(",\"memory_writable_executable\":") && parser.unsignedInteger(memoryWritableExecutable) &&
        parser.literal(",\"memory_special_executable\":") && parser.unsignedInteger(memorySpecialExecutable) &&
        parser.literal(",\"listeners_b64\":") && parser.string(listenersText) &&
        parser.literal(",\"remotes_b64\":") && parser.string(remotesText) &&
        parser.literal(",\"network_sockets_b64\":") && parser.string(networkSocketsText) &&
        parser.literal(",\"established\":") && parser.signedInteger(established) &&
        parser.literal(",\"attributed\":") && parser.signedInteger(attributed) &&
        parser.literal(",\"unattributed\":") && parser.signedInteger(unattributed) &&
        parser.literal(",\"multi_owner\":") && parser.signedInteger(multiOwner) &&
        parser.literal(",\"modules_b64\":") && parser.string(modulesText) &&
        parser.literal(",\"mounts_b64\":") && parser.string(mountsText) &&
        parser.literal(",\"critical_hashes_b64\":") && parser.string(hashesText) &&
        parser.literal(",\"sysctls_b64\":") && parser.string(sysctlsText) &&
        parser.literal(",\"persistence_entries_b64\":") && parser.string(persistenceEntriesText) &&
        parser.literal(",\"package_integrity_b64\":") && parser.string(packageIntegrityText) &&
        parser.literal(",\"persistence_surface_coverage_b64\":") &&
            parser.string(persistenceSurfaceCoverageText) &&
        parser.literal(",\"persistence_surface_coverage_omitted\":") &&
            parser.unsignedInteger(persistenceSurfaceCoverageOmitted) &&
        parser.literal(",\"persistence_scanned\":") && parser.unsignedInteger(persistenceScanned) &&
        parser.literal(",\"persistence_truncated\":") && parser.unsignedInteger(persistenceTruncated) &&
        parser.literal(",\"package_metadata_lines\":") && parser.unsignedInteger(packageMetadataLines) &&
        parser.literal(",\"package_files_checked\":") && parser.unsignedInteger(packageFilesChecked) &&
        parser.literal(",\"package_mismatches\":") && parser.unsignedInteger(packageMismatches) &&
        parser.literal(",\"package_missing\":") && parser.unsignedInteger(packageMissing) &&
        parser.literal(",\"package_backend\":") && parser.string(packageBackend) &&
        parser.literal(",\"resource_meters_b64\":") && parser.string(resourceMetersText) &&
        parser.literal(",\"kernel_taint\":") && parser.signedInteger(taint) &&
        parser.literal("}") && parser.finished();
    if (!parsed) { error = "collector JSON does not match snapshot schema"; return false; }
    if (schema != kCollectorSnapshotSchemaVersion || sequence == 0U || captured <= 0 || pid <= 0 || uid < 0 ||
        collectorSessionId.size() != 36U || collectorStartedUnixMs <= 0 ||
        memoryMapsBackend.empty() ||
        established < 0 || established > std::numeric_limits<int>::max() ||
        attributed < 0 || attributed > std::numeric_limits<int>::max() ||
        unattributed < 0 || unattributed > std::numeric_limits<int>::max() ||
        multiOwner < 0 || multiOwner > std::numeric_limits<int>::max() ||
        taint < 0 || taint > std::numeric_limits<int>::max()) {
        error = "collector JSON contains invalid scalar values";
        return false;
    }
    Bytes processes, memoryMaps, listeners, remotes, networkSockets, modules, mounts, hashes, sysctls;
    Bytes persistenceEntries, packageIntegrity, persistenceSurfaceCoverage, resourceMeters;
    if (!base64Decode(processesText, processes, error) ||
        !base64Decode(memoryMapsText, memoryMaps, error) ||
        !base64Decode(listenersText, listeners, error) ||
        !base64Decode(remotesText, remotes, error) ||
        !base64Decode(networkSocketsText, networkSockets, error) ||
        !base64Decode(modulesText, modules, error) ||
        !base64Decode(mountsText, mounts, error) ||
        !base64Decode(hashesText, hashes, error) ||
        !base64Decode(sysctlsText, sysctls, error) ||
        !base64Decode(persistenceEntriesText, persistenceEntries, error) ||
        !base64Decode(packageIntegrityText, packageIntegrity, error) ||
        !base64Decode(persistenceSurfaceCoverageText, persistenceSurfaceCoverage, error) ||
        !base64Decode(resourceMetersText, resourceMeters, error)) return false;
    CollectorSnapshot result;
    result.schemaVersion = kCollectorSnapshotSchemaVersion;
    result.collectorSequence = sequence;
    result.capturedUnixMs = captured;
    result.collectorPid = static_cast<int>(pid);
    result.collectorUid = static_cast<int>(uid);
    result.collectorSessionId = std::move(collectorSessionId);
    result.collectorStartedUnixMs = collectorStartedUnixMs;
    result.collectorUptimeMs = collectorUptimeMs;
    result.collectorRequestsServed = collectorRequestsServed;
    result.collectorResponseFailures = collectorResponseFailures;
    result.processEventAvailable = processEventAvailable;
    result.processEventSubscribed = processEventSubscribed;
    result.processEventSequence = processEventSequence;
    result.processEventSubscriptionBootTicks = processEventSubscriptionBootTicks;
    result.processEventDropped = processEventDropped;
    result.processEventKernelSequenceGaps = processEventKernelSequenceGaps;
    result.processEventSocketDrops = processEventSocketDrops;
    result.processEventRingEvictions = processEventRingEvictions;
    result.processEventOverruns = processEventOverruns;
    result.processEventReceiveBufferBytes = processEventReceiveBufferBytes;
    result.memoryMaps.available = memoryMapsAvailable;
    result.memoryMaps.truncated = memoryMapsTruncated;
    result.memoryMaps.backend = std::move(memoryMapsBackend);
    result.memoryMaps.processesConsidered = memoryProcessesConsidered;
    result.memoryMaps.processesScanned = memoryProcessesScanned;
    result.memoryMaps.unreadableProcesses = memoryUnreadableProcesses;
    result.memoryMaps.skippedProcesses = memorySkippedProcesses;
    result.memoryMaps.linesScanned = memoryLinesScanned;
    result.memoryMaps.malformedLines = memoryMalformedLines;
    result.memoryMaps.oversizedLines = memoryOversizedLines;
    result.memoryMaps.executableMappings = memoryExecutableMappings;
    result.memoryMaps.recordsTruncated = memoryRecordsTruncated;
    result.memoryMaps.processesTruncated = memoryProcessesTruncated;
    result.memoryMaps.anonymousExecutableMappings = memoryAnonymousExecutable;
    result.memoryMaps.memfdExecutableMappings = memoryMemfdExecutable;
    result.memoryMaps.deletedExecutableMappings = memoryDeletedExecutable;
    result.memoryMaps.writableExecutableMappings = memoryWritableExecutable;
    result.memoryMaps.specialExecutableMappings = memorySpecialExecutable;
    result.sockets.established = static_cast<int>(established);
    result.persistence.scannedEntries = persistenceScanned;
    result.persistence.surfaceCoverageOmitted = persistenceSurfaceCoverageOmitted;
    result.persistence.truncatedEntries = persistenceTruncated;
    result.persistence.packageMetadataLines = packageMetadataLines;
    result.persistence.packageFilesChecked = packageFilesChecked;
    result.persistence.packageMismatches = packageMismatches;
    result.persistence.packageMissing = packageMissing;
    result.persistence.packageBackend = std::move(packageBackend);
    result.kernelTaint = static_cast<int>(taint);
    if (!decodeProcesses(processes, result.processes, error) ||
        !decodeMemoryMaps(memoryMaps, result.processes, result.memoryMaps, error) ||
        !decodeSet(listeners, result.sockets.listeners, error) ||
        !decodeSet(remotes, result.sockets.remotes, error) ||
        !decodeNetworkSockets(networkSockets, result.processes, result.sockets, error) ||
        !decodeSet(modules, result.modules, error) ||
        !decodeSet(mounts, result.mounts, error) ||
        !decodeMap(hashes, result.criticalHashes, error) ||
        !decodeMap(sysctls, result.sysctls, error) ||
        !decodeMap(persistenceEntries, result.persistence.entries, error) ||
        !decodeMap(packageIntegrity, result.persistence.packageIntegrity, error) ||
        !decodePersistenceSurfaceCoverage(persistenceSurfaceCoverage,
                                          result.persistence.surfaceCoverage, error) ||
        !decodeResourceMeterInventory(resourceMeters, result.resourceMeters, error)) return false;
    if (result.sockets.attributed != attributed ||
        result.sockets.unattributed != unattributed ||
        result.sockets.multiOwner != multiOwner) {
        error = "collector JSON network attribution counters do not match payload";
        return false;
    }
    if (!validateMemoryMapSnapshot(result.memoryMaps, error)) return false;
    snapshot = std::move(result);
    return true;
}

CollectorSnapshot collectSystemSnapshot(std::uint64_t sequence,
                                        const CollectorSessionState& session,
                                        const MemoryMapScanLimits& memoryMapLimits,
                                        const ResourceMeterInventory* cachedResourceMeters) {
    CollectorSnapshot snapshot;
    snapshot.collectorSequence = sequence;
    snapshot.capturedUnixMs = unixMilliseconds();
    snapshot.collectorPid = static_cast<int>(::getpid());
    snapshot.collectorUid = static_cast<int>(::geteuid());
    snapshot.collectorSessionId = session.sessionId;
    snapshot.collectorStartedUnixMs = session.startedUnixMs;
    const auto uptime = std::chrono::duration_cast<std::chrono::milliseconds>(
        Clock::now() - session.startedMonotonic).count();
    snapshot.collectorUptimeMs = uptime > 0 ? static_cast<std::uint64_t>(uptime) : 0U;
    snapshot.collectorRequestsServed = session.requestsServed;
    snapshot.collectorResponseFailures = session.responseFailures;
    snapshot.processes = scanProcesses();
    snapshot.memoryMaps = scanExecutableMemoryMaps(snapshot.processes, memoryMapLimits);
    snapshot.sockets = scanSockets(snapshot.processes);
    snapshot.modules = scanModules();
    snapshot.mounts = scanMounts();
    snapshot.criticalHashes = scanCriticalFiles();
    snapshot.sysctls = scanSysctls();
    snapshot.persistence = scanPersistence();
    if (cachedResourceMeters != nullptr && cachedResourceMeters->sampledUnixMs > 0) {
        snapshot.resourceMeters = *cachedResourceMeters;
    } else {
        snapshot.resourceMeters = collectResourceMeterInventory(snapshot.processes);
    }
    snapshot.kernelTaint = readKernelTaint();
    return snapshot;
}

CollectorClient::CollectorClient(std::string socketPath, std::size_t maxFrameBytes,
                                 bool allowUnprivilegedPeer)
    : socketPath_(std::move(socketPath)), maxFrameBytes_(maxFrameBytes),
      allowUnprivilegedPeer_(allowUnprivilegedPeer) {}

CollectorClient::~CollectorClient() {
    closeWatchLease();
}

bool CollectorClient::connectVerified(int timeoutMs, int& descriptor, std::string& error) {
    descriptor = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        error = std::string("socket failed: ") + std::strerror(errno);
        return false;
    }
    if (!setIoTimeout(descriptor, timeoutMs, error)) {
        ::close(descriptor);
        descriptor = -1;
        return false;
    }
    sockaddr_un address{};
    if (!setSocketPath(address, socketPath_, error)) {
        ::close(descriptor);
        descriptor = -1;
        return false;
    }
    if (::connect(descriptor, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
        error = std::string("connect to ") + socketPath_ + " failed: " + std::strerror(errno);
        ::close(descriptor);
        descriptor = -1;
        return false;
    }

    int peerPid = -1;
    int peerUid = -1;
    int peerGid = -1;
    if (!peerCredentials(descriptor, peerPid, peerUid, peerGid, error)) {
        ::close(descriptor);
        descriptor = -1;
        return false;
    }
    health_.peerPid = peerPid;
    health_.peerUid = peerUid;
    health_.peerGid = peerGid;
    health_.peerVerified = allowUnprivilegedPeer_ || peerUid == 0;
    if (!health_.peerVerified) {
        error = "collector peer UID is not root; use development override only for testing";
        ::close(descriptor);
        descriptor = -1;
        return false;
    }
    return true;
}

bool CollectorClient::openWatchLease(std::string& error) {
    watchLeaseRequested_ = true;
    return establishWatchLease(error);
}

bool CollectorClient::establishWatchLease(std::string& error) {
    if (leaseDescriptor_ >= 0) return true;
    ++health_.requests;
    int descriptor = -1;
    if (!connectVerified(3000, descriptor, error)) goto fail;
    {
        const std::uint64_t sequence = nextSequence_++;
        CollectorFrame response;
        if (!sendCollectorFrame(
                descriptor,
                {CollectorMessageType::WatchLeaseRequest, sequence, "{}"},
                maxFrameBytes_, error) ||
            !receiveCollectorFrame(descriptor, maxFrameBytes_, response, error)) {
            ::close(descriptor);
            goto fail;
        }
        if (response.sequence != sequence) {
            error = "collector watch-lease response sequence mismatch";
            ::close(descriptor);
            goto fail;
        }
        if (response.type == CollectorMessageType::ErrorResponse) {
            error = "collector error: " + response.payload;
            ::close(descriptor);
            goto fail;
        }
        if (response.type != CollectorMessageType::WatchLeaseResponse ||
            response.payload != "{\"status\":\"leased\"}") {
            error = "collector watch-lease response mismatch";
            ::close(descriptor);
            goto fail;
        }
        leaseDescriptor_ = descriptor;
        health_.connected = true;
        health_.lastSequence = sequence;
        health_.lastError.clear();
        return true;
    }

fail:
    ++health_.failures;
    health_.connected = false;
    health_.lastError = error;
    return false;
}

void CollectorClient::closeWatchLease() {
    watchLeaseRequested_ = false;
    if (leaseDescriptor_ < 0) return;
    (void)::shutdown(leaseDescriptor_, SHUT_RDWR);
    (void)::close(leaseDescriptor_);
    leaseDescriptor_ = -1;
}

bool CollectorClient::ensureWatchLease(std::string& error) {
    if (!watchLeaseRequested_) return true;
    if (leaseDescriptor_ >= 0) {
        pollfd descriptor{leaseDescriptor_, static_cast<short>(POLLIN | POLLHUP | POLLERR), 0};
        const int ready = ::poll(&descriptor, 1U, 0);
        if (ready < 0 && errno != EINTR) {
            error = std::string("collector watch-lease poll failed: ") + std::strerror(errno);
            return false;
        }
        if (ready == 0 || (ready < 0 && errno == EINTR)) return true;
        if ((descriptor.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) return true;
        (void)::close(leaseDescriptor_);
        leaseDescriptor_ = -1;
    }
    return establishWatchLease(error);
}

bool CollectorClient::transact(CollectorMessageType requestType, const std::string& requestPayload,
                               CollectorMessageType expectedResponse, CollectorFrame& response,
                               std::string& error) {
    ++health_.requests;
    int descriptor = -1;
    if (!ensureWatchLease(error)) goto fail;
    if (!connectVerified(requestType == CollectorMessageType::SnapshotRequest ? 30000 : 3000,
                         descriptor, error)) goto fail;
    {
        const std::uint64_t sequence = nextSequence_++;
        if (!sendCollectorFrame(descriptor, {requestType, sequence, requestPayload}, maxFrameBytes_, error) ||
            !receiveCollectorFrame(descriptor, maxFrameBytes_, response, error)) {
            ::close(descriptor);
            goto fail;
        }
        ::close(descriptor);
        if (response.sequence != sequence) { error = "collector response sequence mismatch"; goto fail; }
        if (response.type == CollectorMessageType::ErrorResponse) {
            error = "collector error: " + response.payload;
            goto fail;
        }
        if (response.type != expectedResponse) { error = "collector response type mismatch"; goto fail; }
        health_.connected = true;
        health_.lastSequence = sequence;
        health_.lastError.clear();
        return true;
    }

fail:
    ++health_.failures;
    health_.connected = false;
    health_.lastError = error;
    return false;
}

bool CollectorClient::ping(CollectorPong& pong, std::string& error) {
    CollectorFrame response;
    if (!transact(CollectorMessageType::PingRequest, "{}",
                  CollectorMessageType::PongResponse, response, error)) return false;
    if (!collectorPongFromJson(response.payload, pong, maxFrameBytes_, error)) {
        ++health_.failures;
        health_.connected = false;
        health_.lastError = error;
        return false;
    }
    if (pong.protocolVersion != kCollectorProtocolVersion ||
        pong.snapshotSchemaVersion != kCollectorSnapshotSchemaVersion) {
        error = "collector Pong compatibility mismatch: protocol v" +
            std::to_string(pong.protocolVersion) + ", snapshot v" +
            std::to_string(pong.snapshotSchemaVersion);
        ++health_.failures;
        health_.connected = false;
        health_.lastError = error;
        return false;
    }
    return true;
}

bool CollectorClient::ping(std::string& error) {
    CollectorPong pong;
    return ping(pong, error);
}

bool CollectorClient::requestSnapshot(CollectorSnapshot& snapshot, std::string& error) {
    CollectorFrame response;
    if (!transact(CollectorMessageType::SnapshotRequest, "{}",
                  CollectorMessageType::SnapshotResponse, response, error)) return false;
    if (!collectorSnapshotFromJson(response.payload, snapshot, maxFrameBytes_, error)) {
        ++health_.failures;
        health_.connected = false;
        health_.lastError = error;
        return false;
    }
    if (snapshot.collectorSequence != response.sequence) {
        error = "collector snapshot sequence does not match frame sequence";
        ++health_.failures;
        health_.connected = false;
        health_.lastError = error;
        return false;
    }
    return true;
}

bool CollectorClient::requestProcessEvents(std::uint64_t afterSequence, std::uint32_t maximum,
                                           ProcessEventBatch& batch, std::string& error) {
    CollectorFrame response;
    const std::string request = encodeProcessEventRequest(afterSequence, maximum);
    if (!transact(CollectorMessageType::ProcessEventsRequest, request,
                  CollectorMessageType::ProcessEventsResponse, response, error)) return false;
    if (!decodeProcessEventBatch(response.payload, batch, maxFrameBytes_, error)) {
        ++health_.failures;
        health_.connected = false;
        health_.lastError = error;
        return false;
    }
    return true;
}

bool CollectorClient::requestNetworkEvents(std::uint64_t afterSequence, std::uint32_t maximum,
                                           NetworkEventBatch& batch, std::string& error) {
    CollectorFrame response;
    const std::string request = encodeNetworkEventRequest(afterSequence, maximum);
    if (!transact(CollectorMessageType::NetworkEventsRequest, request,
                  CollectorMessageType::NetworkEventsResponse, response, error)) return false;
    if (!decodeNetworkEventBatch(response.payload, batch, maxFrameBytes_, error)) {
        ++health_.failures;
        health_.connected = false;
        health_.lastError = error;
        return false;
    }
    return true;
}

int runCollectorServer(const CollectorServerOptions& options) {
    if (::geteuid() != 0 && !options.allowNonRoot) {
        std::cerr << "rescue-collector must run as root (or use --allow-non-root for development only)\n";
        return 1;
    }

    CollectorSessionState session;
    session.sessionId = generateUuidV4();
    if (session.sessionId.empty()) {
        std::cerr << "collector could not generate session identity\n";
        return 1;
    }
    session.startedUnixMs = unixMilliseconds();
    session.startedMonotonic = Clock::now();

    ProcessEventMonitor processEvents(options.processEventBuffer);
    NetworkEventMonitor networkEvents(options.networkEventBuffer, options.networkBackend);
    auto nextNetworkSample = std::chrono::steady_clock::now();
    ResourceMeterInventory cachedResourceMeters;
    auto nextResourceMeterSample = std::chrono::steady_clock::now();
    std::string processEventStartError;
    if (options.processEventsEnabled) {
        if (!processEvents.start(processEventStartError)) {
            std::cerr << "process-event telemetry unavailable; snapshot reconciliation remains active: "
                      << processEventStartError << '\n';
        }
    }
    std::string networkKernelStartError;
    if (options.networkEventsEnabled && options.networkBackend != "polling") {
        if (!networkEvents.startKernel(networkKernelStartError)) {
            std::cerr << "kernel conntrack telemetry unavailable; proc-net delta fallback remains active: "
                      << networkKernelStartError << '\n';
        }
    }

    std::string error;
    int listener = -1;
    bool inheritedListener = false;
    if (!acquireSystemdListener(options.socketPath, listener, inheritedListener, error)) {
        std::cerr << "collector socket activation failed: " << error << '\n';
        return 1;
    }
    if (!inheritedListener) {
        std::error_code filesystemError;
        const std::filesystem::path socketPath(options.socketPath);
        if (!socketPath.has_parent_path()) {
            std::cerr << "collector socket path must include a directory\n";
            return 1;
        }
        std::filesystem::create_directories(socketPath.parent_path(), filesystemError);
        if (filesystemError) {
            std::cerr << "could not create collector socket directory: "
                      << filesystemError.message() << '\n';
            return 1;
        }
        struct stat existing{};
        if (::lstat(options.socketPath.c_str(), &existing) == 0) {
            if (!S_ISSOCK(existing.st_mode)) {
                std::cerr << "refusing to replace non-socket path: " << options.socketPath << '\n';
                return 1;
            }
            if (::unlink(options.socketPath.c_str()) != 0) {
                std::cerr << "could not remove stale collector socket: "
                          << std::strerror(errno) << '\n';
                return 1;
            }
        } else if (errno != ENOENT) {
            std::cerr << "could not inspect collector socket path: "
                      << std::strerror(errno) << '\n';
            return 1;
        }

        listener = ::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        if (listener < 0) {
            std::cerr << "collector socket failed: " << std::strerror(errno) << '\n';
            return 1;
        }
        sockaddr_un address{};
        if (!setSocketPath(address, options.socketPath, error) ||
            ::bind(listener, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            std::cerr << (error.empty()
                              ? std::string("collector bind failed: ") + std::strerror(errno)
                              : error)
                      << '\n';
            ::close(listener);
            return 1;
        }
        if (::chmod(options.socketPath.c_str(), static_cast<mode_t>(options.socketMode)) != 0) {
            std::cerr << "collector chmod failed: " << std::strerror(errno) << '\n';
            ::close(listener);
            ::unlink(options.socketPath.c_str());
            return 1;
        }
        if (!options.socketGroup.empty()) {
            const group* groupEntry = ::getgrnam(options.socketGroup.c_str());
            if (groupEntry != nullptr) {
                if (::chown(options.socketPath.c_str(), static_cast<uid_t>(-1),
                            groupEntry->gr_gid) != 0) {
                    std::cerr << "collector chown failed: " << std::strerror(errno) << '\n';
                    ::close(listener);
                    ::unlink(options.socketPath.c_str());
                    return 1;
                }
            } else if (::geteuid() == 0) {
                std::cerr << "collector group does not exist: " << options.socketGroup << '\n';
                ::close(listener);
                ::unlink(options.socketPath.c_str());
                return 1;
            }
        }
        if (::listen(listener, 16) != 0) {
            std::cerr << "collector listen failed: " << std::strerror(errno) << '\n';
            ::close(listener);
            ::unlink(options.socketPath.c_str());
            return 1;
        }
    }
    struct WatchLease {
        int descriptor{-1};
        int peerPid{-1};
        int peerUid{-1};
        int peerGid{-1};
    };
    enum class PendingClientPhase {
        ReceivingRequest,
        SendingResponse,
    };
    struct PendingClient {
        int descriptor{-1};
        int peerPid{-1};
        int peerUid{-1};
        int peerGid{-1};
        PendingClientPhase phase{PendingClientPhase::ReceivingRequest};
        Clock::time_point deadline{};
        CollectorFrame request{};
        bool requestStarted{false};
        std::uint16_t requestRawType{0};
        std::uint32_t requestTotalLength{0};
        std::size_t requestExpectedOffset{0};
        CollectorFrame response{};
        std::size_t responseOffset{0};
        bool responseSent{false};
        bool keepClientAsLease{false};
    };
    enum class ClientIoResult {
        Wait,
        Complete,
        Closed,
        Invalid,
    };

    constexpr std::size_t kMaximumWatchLeases = 64U;
    constexpr std::size_t kMaximumPendingClients = 16U;
    constexpr std::size_t kMaximumPendingClientsPerUid = 4U;
    constexpr int kClientAbsoluteDeadlineMs = 30000;
    std::vector<WatchLease> watchLeases;
    std::vector<PendingClient> pendingClients;
    auto idleDeadline = std::chrono::steady_clock::now() +
        std::chrono::milliseconds(options.idleExitMs);

    auto pendingCountForUid = [&](int peerUid) {
        return static_cast<std::size_t>(std::count_if(
            pendingClients.begin(), pendingClients.end(),
            [peerUid](const PendingClient& client) { return client.peerUid == peerUid; }));
    };

    auto receivePendingPacket = [&](PendingClient& client, std::string& clientError) {
        Bytes packet(kCollectorFrameHeaderBytes + kCollectorPacketPayloadBytes + 1U, 0U);
        iovec vector{};
        vector.iov_base = packet.data();
        vector.iov_len = packet.size();
        msghdr message{};
        message.msg_iov = &vector;
        message.msg_iovlen = 1;
        ssize_t received = -1;
        do {
            message.msg_flags = 0;
            received = ::recvmsg(client.descriptor, &message, MSG_DONTWAIT);
        } while (received < 0 && errno == EINTR);
        if (received < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return ClientIoResult::Wait;
            clientError = std::string("collector receive failed: ") + std::strerror(errno);
            return ClientIoResult::Invalid;
        }
        if (received == 0) return ClientIoResult::Closed;
        if ((message.msg_flags & MSG_TRUNC) != 0) {
            clientError = "collector transport packet exceeds packet limit";
            return ClientIoResult::Invalid;
        }
        packet.resize(static_cast<std::size_t>(received));

        std::uint16_t rawType = 0;
        std::uint64_t sequence = 0;
        std::uint32_t totalLength = 0;
        std::uint32_t flags = 0;
        if (!parseTransportHeader(packet, rawType, sequence, totalLength, flags, clientError)) {
            return ClientIoResult::Invalid;
        }
        client.request.sequence = sequence;
        if (totalLength > options.maxFrameBytes) {
            clientError = "collector payload exceeds configured frame limit";
            return ClientIoResult::Invalid;
        }
        CollectorMessageType type{};
        if (!decodeMessageType(rawType, type, clientError)) return ClientIoResult::Invalid;

        const std::size_t chunkLength = packet.size() - kCollectorFrameHeaderBytes;
        if (!client.requestStarted) {
            client.requestStarted = true;
            client.requestRawType = rawType;
            client.requestTotalLength = totalLength;
            client.request.type = type;
            client.request.payload.clear();
            if (flags == 0U) {
                if (chunkLength != totalLength) {
                    clientError = "collector frame length is invalid";
                    return ClientIoResult::Invalid;
                }
                client.request.payload.assign(
                    reinterpret_cast<const char*>(packet.data() + kCollectorFrameHeaderBytes),
                    chunkLength);
                return ClientIoResult::Complete;
            }
            if ((flags & kCollectorFragmentFlag) == 0U || totalLength == 0U) {
                clientError = "collector frame uses unsupported flags";
                return ClientIoResult::Invalid;
            }
            client.request.payload.reserve(totalLength);
            client.requestExpectedOffset = 0U;
        } else {
            if (rawType != client.requestRawType || sequence != client.request.sequence ||
                totalLength != client.requestTotalLength ||
                (flags & kCollectorFragmentFlag) == 0U) {
                clientError = "collector fragment metadata does not match logical frame";
                return ClientIoResult::Invalid;
            }
        }

        const std::uint32_t chunkOffset = flags & kCollectorFragmentOffsetMask;
        if (chunkLength == 0U || chunkLength > kCollectorPacketPayloadBytes ||
            chunkOffset != client.requestExpectedOffset ||
            client.requestExpectedOffset + chunkLength > client.requestTotalLength ||
            (client.requestExpectedOffset + chunkLength < client.requestTotalLength &&
             chunkLength != kCollectorPacketPayloadBytes)) {
            clientError = "collector fragment sequence is invalid";
            return ClientIoResult::Invalid;
        }
        client.request.payload.append(
            reinterpret_cast<const char*>(packet.data() + kCollectorFrameHeaderBytes), chunkLength);
        client.requestExpectedOffset += chunkLength;
        return client.requestExpectedOffset == client.requestTotalLength
            ? ClientIoResult::Complete : ClientIoResult::Wait;
    };

    auto sendPendingPacket = [&](PendingClient& client, std::string& clientError) {
        if (client.response.payload.size() >
            static_cast<std::size_t>(kCollectorFragmentOffsetMask)) {
            clientError = "collector payload exceeds frame limit";
            return ClientIoResult::Invalid;
        }
        Bytes packet;
        bool finalPacket = false;
        if (client.response.payload.size() <= kCollectorPacketPayloadBytes) {
            if (client.responseSent) return ClientIoResult::Complete;
            packet = encodeCollectorFrame(client.response, options.maxFrameBytes, clientError);
            if (packet.empty() && !client.response.payload.empty()) return ClientIoResult::Invalid;
            finalPacket = true;
        } else {
            if (client.responseOffset >= client.response.payload.size()) return ClientIoResult::Complete;
            const std::size_t count = std::min(kCollectorPacketPayloadBytes,
                client.response.payload.size() - client.responseOffset);
            const auto type = static_cast<std::uint16_t>(client.response.type);
            packet.reserve(kCollectorFrameHeaderBytes + count);
            appendU32(packet, kCollectorProtocolMagic);
            packet.push_back(static_cast<unsigned char>((kCollectorProtocolVersion >> 8U) & 0xffU));
            packet.push_back(static_cast<unsigned char>(kCollectorProtocolVersion & 0xffU));
            packet.push_back(static_cast<unsigned char>((type >> 8U) & 0xffU));
            packet.push_back(static_cast<unsigned char>(type & 0xffU));
            appendU64(packet, client.response.sequence);
            appendU32(packet, static_cast<std::uint32_t>(client.response.payload.size()));
            appendU32(packet, kCollectorFragmentFlag |
                static_cast<std::uint32_t>(client.responseOffset));
            packet.insert(packet.end(),
                client.response.payload.begin() + static_cast<std::ptrdiff_t>(client.responseOffset),
                client.response.payload.begin() + static_cast<std::ptrdiff_t>(client.responseOffset + count));
            finalPacket = client.responseOffset + count == client.response.payload.size();
        }

        ssize_t sent = -1;
        do {
            sent = ::send(client.descriptor, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        } while (sent < 0 && errno == EINTR);
        if (sent < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return ClientIoResult::Wait;
            clientError = std::string("collector send failed: ") + std::strerror(errno);
            return ClientIoResult::Invalid;
        }
        if (static_cast<std::size_t>(sent) != packet.size()) {
            clientError = "collector sent a partial SOCK_SEQPACKET packet";
            return ClientIoResult::Invalid;
        }
        if (client.response.payload.size() <= kCollectorPacketPayloadBytes) {
            client.responseSent = true;
        } else {
            client.responseOffset += packet.size() - kCollectorFrameHeaderBytes;
        }
        return finalPacket ? ClientIoResult::Complete : ClientIoResult::Wait;
    };

    std::cout << "rescue-collector listening on " << options.socketPath
              << " as UID " << ::geteuid()
              << "; activation=" << (inheritedListener ? "systemd-socket" : "self-bound")
              << "; idle-exit-ms=" << options.idleExitMs
              << "; process events="
              << (processEvents.descriptor() >= 0 ? "cn_proc" : "polling-only")
              << "; network events="
              << (networkEvents.kernelDescriptor() >= 0
                      ? "conntrack+proc-net-delta" : "proc-net-delta")
              << "; session=" << session.sessionId << '\n';

    auto prepareResponse = [&](PendingClient& client) {
        const CollectorFrame& request = client.request;
        CollectorFrame response;
        response.sequence = request.sequence;
        bool keepClientAsLease = false;
        if (request.sequence == 0U) {
            response.type = CollectorMessageType::ErrorResponse;
            response.payload = "invalid request sequence";
        } else if (request.type == CollectorMessageType::WatchLeaseRequest) {
            if (request.payload != "{}") {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = "invalid watch-lease payload";
            } else if (watchLeases.size() >= kMaximumWatchLeases) {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = "collector watch-lease limit reached";
            } else {
                response.type = CollectorMessageType::WatchLeaseResponse;
                response.payload = "{\"status\":\"leased\"}";
                keepClientAsLease = true;
            }
        } else if (request.type == CollectorMessageType::PingRequest) {
            if (request.payload != "{}") {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = "invalid ping payload";
            } else {
                response.type = CollectorMessageType::PongResponse;
                response.payload = "{\"status\":\"ok\",\"protocol\":" +
                    std::to_string(kCollectorProtocolVersion) +
                    ",\"snapshot_schema\":" +
                    std::to_string(kCollectorSnapshotSchemaVersion) +
                    ",\"session_id\":\"" +
                    session.sessionId + "\",\"started_unix_ms\":" +
                    std::to_string(session.startedUnixMs) + ",\"process_events\":" +
                    std::string(processEvents.descriptor() >= 0 ? "true" : "false") +
                    ",\"network_events\":" +
                    std::string(options.networkEventsEnabled ? "true" : "false") +
                    ",\"network_kernel\":" +
                    std::string(networkEvents.kernelDescriptor() >= 0 ? "true" : "false") + "}";
            }
        } else if (request.type == CollectorMessageType::SnapshotRequest) {
            if (request.payload != "{}") {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = "invalid snapshot payload";
            } else {
                processEvents.drain();
                const ProcessEventBatch processHealth = processEvents.batchAfter(0U, 1U);
                const auto resourceNow = std::chrono::steady_clock::now();
                CollectorSnapshot snapshot = collectSystemSnapshot(
                    request.sequence, session, options.memoryMapLimits,
                    cachedResourceMeters.sampledUnixMs > 0 ? &cachedResourceMeters : nullptr);
                if (cachedResourceMeters.sampledUnixMs <= 0 ||
                    resourceNow >= nextResourceMeterSample) {
                    ResourceMeterInventory nextResourceMeters = collectResourceMeterInventory(snapshot.processes);
                    if (cachedResourceMeters.sampledUnixMs > 0) {
                        deriveResourceMeterDeltaWindow(cachedResourceMeters, nextResourceMeters);
                    }
                    cachedResourceMeters = std::move(nextResourceMeters);
                    snapshot.resourceMeters = cachedResourceMeters;
                    nextResourceMeterSample = resourceNow +
                        std::chrono::milliseconds(kResourceMeterSampleIntervalMs);
                }
                snapshot.processEventAvailable = processHealth.available;
                snapshot.processEventSubscribed = processHealth.subscribed;
                snapshot.processEventSequence = processHealth.lastSequence;
                snapshot.processEventSubscriptionBootTicks = processHealth.subscriptionBootTicks;
                snapshot.processEventDropped = processHealth.droppedEvents;
                snapshot.processEventKernelSequenceGaps = processHealth.kernelSequenceGaps;
                snapshot.processEventSocketDrops = processHealth.socketDropEvents;
                snapshot.processEventRingEvictions = processHealth.ringEvictions;
                snapshot.processEventOverruns = processHealth.overrunEvents;
                snapshot.processEventReceiveBufferBytes = processHealth.receiveBufferBytes;
                response.payload = collectorSnapshotToJson(snapshot);
                if (response.payload.empty()) {
                    response.type = CollectorMessageType::ErrorResponse;
                    response.payload = "collector snapshot encoding failed";
                } else {
                    response.type = CollectorMessageType::SnapshotResponse;
                }
            }
        } else if (request.type == CollectorMessageType::ProcessEventsRequest) {
            std::uint64_t afterSequence = 0;
            std::uint32_t maximum = 0;
            if (!decodeProcessEventRequest(request.payload, afterSequence, maximum, error)) {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = error;
            } else {
                processEvents.drain();
                const ProcessEventBatch batch = processEvents.batchAfter(afterSequence, maximum);
                response.payload = encodeProcessEventBatch(batch, options.maxFrameBytes, error);
                if (response.payload.empty() && !batch.events.empty()) {
                    response.type = CollectorMessageType::ErrorResponse;
                    response.payload = error;
                } else {
                    response.type = CollectorMessageType::ProcessEventsResponse;
                }
            }
        } else if (request.type == CollectorMessageType::NetworkEventsRequest) {
            std::uint64_t afterSequence = 0;
            std::uint32_t maximum = 0;
            if (!decodeNetworkEventRequest(request.payload, afterSequence, maximum, error)) {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = error;
            } else if (!options.networkEventsEnabled) {
                response.type = CollectorMessageType::ErrorResponse;
                response.payload = "network-event telemetry is disabled";
            } else {
                networkEvents.sample();
                const NetworkEventBatch batch = networkEvents.batchAfter(afterSequence, maximum);
                response.payload = encodeNetworkEventBatch(batch, options.maxFrameBytes, error);
                if (response.payload.empty() && !batch.events.empty()) {
                    response.type = CollectorMessageType::ErrorResponse;
                    response.payload = error;
                } else {
                    response.type = CollectorMessageType::NetworkEventsResponse;
                }
            }
        } else {
            response.type = CollectorMessageType::ErrorResponse;
            response.payload = "unsupported request type";
        }
        if (response.payload.size() > options.maxFrameBytes) {
            const std::size_t actualBytes = response.payload.size();
            response.type = CollectorMessageType::ErrorResponse;
            response.payload = "collector response exceeds configured frame limit: " +
                std::to_string(actualBytes) + " bytes > " +
                std::to_string(options.maxFrameBytes) + " bytes";
            keepClientAsLease = false;
        }
        client.response = std::move(response);
        client.keepClientAsLease = keepClientAsLease;
        client.phase = PendingClientPhase::SendingResponse;
        client.responseOffset = 0U;
        client.responseSent = false;
        client.deadline = Clock::now() + std::chrono::milliseconds(kClientAbsoluteDeadlineMs);
    };

    while (!stopRequested()) {
        const auto now = std::chrono::steady_clock::now();
        if (options.idleExitMs > 0 && watchLeases.empty() && pendingClients.empty() &&
            now >= idleDeadline) {
            std::cout << "rescue-collector exiting after idle watch-lease timeout\n";
            break;
        }
        if (options.networkEventsEnabled && !watchLeases.empty() && now >= nextNetworkSample) {
            networkEvents.sample();
            nextNetworkSample = now + std::chrono::milliseconds(options.networkSampleMs);
        }

        std::vector<pollfd> descriptors;
        descriptors.reserve(3U + watchLeases.size() + pendingClients.size());
        descriptors.push_back({listener, POLLIN, 0});
        int processIndex = -1;
        int networkIndex = -1;
        if (processEvents.descriptor() >= 0) {
            processIndex = static_cast<int>(descriptors.size());
            descriptors.push_back({processEvents.descriptor(), POLLIN, 0});
        }
        if (networkEvents.kernelDescriptor() >= 0) {
            networkIndex = static_cast<int>(descriptors.size());
            descriptors.push_back({networkEvents.kernelDescriptor(), POLLIN, 0});
        }
        const std::size_t leaseStart = descriptors.size();
        for (const auto& lease : watchLeases) {
            descriptors.push_back({lease.descriptor,
                                   static_cast<short>(POLLIN | POLLHUP | POLLERR), 0});
        }
        const std::size_t clientStart = descriptors.size();
        for (const auto& client : pendingClients) {
            const short desired = client.phase == PendingClientPhase::ReceivingRequest
                ? POLLIN : POLLOUT;
            descriptors.push_back({client.descriptor,
                static_cast<short>(desired | POLLHUP | POLLERR), 0});
        }

        int timeoutMs = 250;
        if (options.idleExitMs > 0 && watchLeases.empty() && pendingClients.empty()) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                idleDeadline - now).count();
            if (remaining <= 0) timeoutMs = 0;
            else timeoutMs = std::min(timeoutMs, static_cast<int>(remaining));
        }
        for (const auto& client : pendingClients) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                client.deadline - now).count();
            if (remaining <= 0) {
                timeoutMs = 0;
                break;
            }
            timeoutMs = std::min(timeoutMs, static_cast<int>(remaining));
        }

        const int ready = ::poll(descriptors.data(), descriptors.size(), timeoutMs);
        if (ready < 0) {
            if (errno == EINTR) continue;
            std::cerr << "collector poll failed: " << std::strerror(errno) << '\n';
            break;
        }
        if (processIndex >= 0 &&
            (descriptors[static_cast<std::size_t>(processIndex)].revents &
             (POLLIN | POLLERR)) != 0) {
            processEvents.drain();
        }
        if (networkIndex >= 0 &&
            (descriptors[static_cast<std::size_t>(networkIndex)].revents &
             (POLLIN | POLLERR)) != 0) {
            networkEvents.drainKernel();
        }

        std::vector<short> leaseEvents(watchLeases.size(), 0);
        for (std::size_t index = 0; index < watchLeases.size(); ++index) {
            leaseEvents[index] = descriptors[leaseStart + index].revents;
        }
        bool leaseClosed = false;
        for (std::size_t reverse = watchLeases.size(); reverse > 0U; --reverse) {
            const std::size_t leaseIndex = reverse - 1U;
            const short events = leaseEvents[leaseIndex];
            if ((events & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) continue;
            (void)::close(watchLeases[leaseIndex].descriptor);
            watchLeases.erase(watchLeases.begin() +
                              static_cast<std::ptrdiff_t>(leaseIndex));
            leaseClosed = true;
        }
        if (leaseClosed && watchLeases.empty() && pendingClients.empty() &&
            options.idleExitMs > 0) {
            idleDeadline = std::chrono::steady_clock::now() +
                std::chrono::milliseconds(options.idleExitMs);
        }

        std::vector<short> clientEvents(pendingClients.size(), 0);
        for (std::size_t index = 0; index < pendingClients.size(); ++index) {
            clientEvents[index] = descriptors[clientStart + index].revents;
        }
        for (std::size_t reverse = pendingClients.size(); reverse > 0U; --reverse) {
            const std::size_t index = reverse - 1U;
            PendingClient& client = pendingClients[index];
            const short events = clientEvents[index];
            const auto clientNow = Clock::now();
            bool removeClient = false;
            bool preserveAsLease = false;

            if (clientNow >= client.deadline) {
                if (client.phase == PendingClientPhase::SendingResponse) {
                    ++session.responseFailures;
                }
                std::cerr << "collector client absolute I/O deadline expired for peer PID "
                          << client.peerPid << " UID " << client.peerUid << '\n';
                removeClient = true;
            } else if ((events & (POLLERR | POLLNVAL)) != 0) {
                if (client.phase == PendingClientPhase::SendingResponse) {
                    ++session.responseFailures;
                }
                removeClient = true;
            } else if (client.phase == PendingClientPhase::ReceivingRequest &&
                       (events & POLLIN) != 0) {
                std::string clientError;
                const ClientIoResult result = receivePendingPacket(client, clientError);
                if (result == ClientIoResult::Complete) {
                    ++session.requestsServed;
                    if (options.idleExitMs > 0) {
                        idleDeadline = Clock::now() +
                            std::chrono::milliseconds(options.idleExitMs);
                    }
                    prepareResponse(client);
                } else if (result == ClientIoResult::Closed) {
                    removeClient = true;
                } else if (result == ClientIoResult::Invalid) {
                    client.response.type = CollectorMessageType::ErrorResponse;
                    client.response.sequence = client.request.sequence;
                    client.response.payload = clientError;
                    client.keepClientAsLease = false;
                    client.phase = PendingClientPhase::SendingResponse;
                    client.responseOffset = 0U;
                    client.responseSent = false;
                    client.deadline = Clock::now() +
                        std::chrono::milliseconds(kClientAbsoluteDeadlineMs);
                }
            } else if (client.phase == PendingClientPhase::SendingResponse &&
                       (events & POLLOUT) != 0) {
                std::string clientError;
                const ClientIoResult result = sendPendingPacket(client, clientError);
                if (result == ClientIoResult::Complete) {
                    preserveAsLease = client.keepClientAsLease;
                    removeClient = true;
                } else if (result == ClientIoResult::Invalid ||
                           result == ClientIoResult::Closed) {
                    ++session.responseFailures;
                    std::cerr << "collector response failed for peer PID " << client.peerPid
                              << " UID " << client.peerUid << ": " << clientError << '\n';
                    removeClient = true;
                }
            }

            if (!removeClient && (events & POLLHUP) != 0) {
                if (client.phase == PendingClientPhase::SendingResponse) {
                    ++session.responseFailures;
                }
                removeClient = true;
            }
            if (!removeClient) continue;

            const int descriptor = client.descriptor;
            const int peerPid = client.peerPid;
            const int peerUid = client.peerUid;
            const int peerGid = client.peerGid;
            pendingClients.erase(pendingClients.begin() + static_cast<std::ptrdiff_t>(index));
            if (preserveAsLease) {
                watchLeases.push_back({descriptor, peerPid, peerUid, peerGid});
                nextNetworkSample = Clock::now();
            } else {
                (void)::close(descriptor);
            }
        }

        if ((descriptors[0].revents & POLLIN) != 0) {
            const int client = ::accept4(
                listener, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
            if (client < 0) {
                if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                    std::cerr << "collector accept failed: " << std::strerror(errno) << '\n';
                }
            } else {
                int peerPid = -1;
                int peerUid = -1;
                int peerGid = -1;
                std::string clientError;
                if (!peerCredentials(client, peerPid, peerUid, peerGid, clientError)) {
                    (void)::close(client);
                } else if (pendingClients.size() >= kMaximumPendingClients ||
                           pendingCountForUid(peerUid) >= kMaximumPendingClientsPerUid) {
                    CollectorFrame busy{CollectorMessageType::ErrorResponse, 0,
                        "collector pending-client budget reached"};
                    (void)sendCollectorFrame(client, busy, options.maxFrameBytes, clientError);
                    (void)::close(client);
                } else {
                    PendingClient pending;
                    pending.descriptor = client;
                    pending.peerPid = peerPid;
                    pending.peerUid = peerUid;
                    pending.peerGid = peerGid;
                    pending.deadline = Clock::now() +
                        std::chrono::milliseconds(kClientAbsoluteDeadlineMs);
                    pendingClients.push_back(std::move(pending));
                }
            }
        }
    }
    for (const auto& client : pendingClients) (void)::close(client.descriptor);
    for (const auto& lease : watchLeases) (void)::close(lease.descriptor);
    ::close(listener);
    if (!inheritedListener) ::unlink(options.socketPath.c_str());
    return 0;
}

} // namespace rescue
