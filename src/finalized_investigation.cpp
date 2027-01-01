#include "rescue/finalized_investigation.hpp"

#include "rescue/correlation.hpp"
#include "rescue/memory_maps.hpp"
#include "rescue/observation.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <map>
#include <openssl/evp.h>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

enum class ContextParseResult { Absent, Valid, Malformed };

bool parseUnsigned(const std::string& text, std::uint64_t& value, int base = 10) {
    if (text.empty()) return false;
    const char* begin = text.data();
    const char* end = begin + text.size();
    if (base == 16 && text.size() > 2U && text[0] == '0' &&
        (text[1] == 'x' || text[1] == 'X')) begin += 2;
    if (begin == end) return false;
    std::uint64_t parsed = 0U;
    const auto result = std::from_chars(begin, end, parsed, base);
    if (result.ec != std::errc{} || result.ptr != end) return false;
    value = parsed;
    return true;
}

bool parseInt(const std::string& text, int& value) {
    if (text.empty()) return false;
    const char* begin = text.data();
    const char* end = begin + text.size();
    int parsed = 0;
    const auto result = std::from_chars(begin, end, parsed, 10);
    if (result.ec != std::errc{} || result.ptr != end) return false;
    value = parsed;
    return true;
}

std::optional<std::string> attribute(const Observation& observation,
                                     const std::string& name) {
    const auto found = observation.attributes.find(name);
    if (found == observation.attributes.end()) return std::nullopt;
    return found->second;
}

bool parseBoolean(const std::string& text, bool& value) {
    if (text == "true") {
        value = true;
        return true;
    }
    if (text == "false") {
        value = false;
        return true;
    }
    return false;
}

bool parseMappingKind(const std::string& text, ExecutableMappingKind& kind) {
    if (text == "file") kind = ExecutableMappingKind::File;
    else if (text == "anonymous") kind = ExecutableMappingKind::Anonymous;
    else if (text == "memfd") kind = ExecutableMappingKind::Memfd;
    else if (text == "deleted") kind = ExecutableMappingKind::Deleted;
    else if (text == "special") kind = ExecutableMappingKind::Special;
    else return false;
    return true;
}

bool hasEventSegmentName(const fs::path& path) {
    const std::string name = path.filename().string();
    constexpr std::size_t prefixBytes = 7U;
    constexpr std::size_t digits = 6U;
    constexpr std::size_t suffixBytes = 9U;
    if (name.size() != prefixBytes + digits + suffixBytes ||
        name.rfind("events-", 0U) != 0U ||
        name.compare(prefixBytes + digits, suffixBytes, ".jsonl.gz") != 0) return false;
    return std::all_of(name.begin() + static_cast<std::ptrdiff_t>(prefixBytes),
                       name.begin() + static_cast<std::ptrdiff_t>(prefixBytes + digits),
                       [](char character) {
                           return std::isdigit(static_cast<unsigned char>(character)) != 0;
                       });
}

std::vector<fs::path> eventSegments(const std::string& directory,
                                    std::size_t maximumSegments,
                                    std::string& error) {
    std::vector<fs::path> result;
    std::error_code filesystemError;
    for (fs::directory_iterator iterator(directory,
                                         fs::directory_options::skip_permission_denied,
                                         filesystemError), end;
         iterator != end && !filesystemError; iterator.increment(filesystemError)) {
        std::error_code typeError;
        const fs::file_status status = iterator->symlink_status(typeError);
        if (typeError || fs::is_symlink(status) || !fs::is_regular_file(status) ||
            !hasEventSegmentName(iterator->path())) continue;
        if (result.size() >= maximumSegments) {
            error = "finalized archive exceeds the investigation segment bound";
            return {};
        }
        result.push_back(iterator->path());
    }
    if (filesystemError) {
        error = "could not enumerate finalized archive: " + filesystemError.message();
        return {};
    }
    std::sort(result.begin(), result.end());
    return result;
}

bool readGzipLine(gzFile stream, std::string& line, std::size_t maximumBytes,
                  std::string& error) {
    line.clear();
    char buffer[16384];
    while (true) {
        char* result = ::gzgets(stream, buffer, static_cast<int>(sizeof(buffer)));
        if (!result) {
            int code = Z_OK;
            const char* message = ::gzerror(stream, &code);
            if (code != Z_OK && code != Z_STREAM_END) {
                error = std::string("gzip read failure: ") +
                        (message ? message : "unknown zlib error");
                return false;
            }
            return !line.empty();
        }
        line += buffer;
        if (!line.empty() && line.back() == '\n') return true;
        if (line.size() > maximumBytes) {
            error = "archive observation exceeds the finalized-investigation line bound";
            return false;
        }
    }
}

void appendBounded(std::vector<Observation>& observations,
                   const Observation& observation,
                   std::size_t maximum,
                   bool& bounded) {
    if (maximum == 0U) return;
    if (observations.size() >= maximum) {
        observations.erase(observations.begin());
        bounded = true;
    }
    observations.push_back(observation);
}

ObservationContext observationContext(const Observation& observation) {
    ObservationContext context;
    context.pid = observation.pid;
    context.parentPid = observation.parentPid;
    context.uid = observation.uid;
    context.attributes = observation.attributes;
    return context;
}

void replayFinding(const Observation& observation,
                   std::map<std::string, Finding>& findings,
                   std::map<std::string, ObservationContext>& contexts,
                   std::size_t maximumFindings,
                   bool& bounded) {
    const auto key = observation.attributes.find("finding_key");
    const auto state = observation.attributes.find("finding_state");
    if (key == observation.attributes.end() || state == observation.attributes.end() ||
        key->second.empty()) return;
    const std::time_t timestamp = observationWallTime(observation);
    if (state->second == "active") {
        auto existing = findings.find(key->second);
        if (existing == findings.end()) {
            if (findings.size() >= maximumFindings) {
                bounded = true;
                return;
            }
            findings.emplace(key->second,
                             Finding{observation.severity, observation.source,
                                     observation.message, timestamp, timestamp, true});
        } else {
            existing->second.severity = observation.severity;
            existing->second.category = observation.source;
            existing->second.message = observation.message;
            existing->second.lastSeen = timestamp;
            existing->second.active = true;
        }
        contexts[key->second] = observationContext(observation);
    } else if (state->second == "resolved") {
        const auto existing = findings.find(key->second);
        if (existing != findings.end()) {
            existing->second.active = false;
            existing->second.lastSeen = timestamp;
        }
    }
}

bool updateProcessMetadata(const Observation& observation, ProcessInfo& process) {
    bool updated = false;
    if (observation.parentPid) {
        process.parentPid = *observation.parentPid;
        updated = true;
    }
    if (observation.uid) {
        process.uid = *observation.uid;
        updated = true;
    }
    const auto setString = [&](const char* key, std::string& destination) {
        const auto value = attribute(observation, key);
        if (!value || value->empty()) return false;
        destination = *value;
        return true;
    };
    updated = setString("process_name", process.name) || updated;
    updated = setString("executable", process.exe) || updated;
    updated = setString("command_line", process.commandLine) || updated;
    updated = setString("network_namespace", process.netNamespace) || updated;
    updated = setString("cgroup", process.cgroup) || updated;
    const auto tracer = attribute(observation, "tracer_pid");
    if (tracer) {
        int parsed = 0;
        if (parseInt(*tracer, parsed) && parsed >= 0) {
            process.tracerPid = parsed;
            updated = true;
        }
    }
    return updated;
}

ContextParseResult mappingFromObservation(const Observation& observation,
                                          int pid,
                                          std::uint64_t startTimeTicks,
                                          ExecutableMapping& mapping) {
    const auto start = attribute(observation, "mapping_start");
    if (!start) return ContextParseResult::Absent;
    const auto end = attribute(observation, "mapping_end");
    const auto permissions = attribute(observation, "mapping_permissions");
    const auto kind = attribute(observation, "mapping_kind");
    const auto path = attribute(observation, "mapping_path");
    const auto device = attribute(observation, "mapping_device");
    const auto inode = attribute(observation, "mapping_inode");
    const auto deleted = attribute(observation, "mapping_deleted");
    if (!end || !permissions || !kind || !path || !device || !inode || !deleted ||
        permissions->size() != 4U) return ContextParseResult::Malformed;

    mapping = {};
    mapping.pid = pid;
    mapping.processStartTimeTicks = startTimeTicks;
    if (!parseUnsigned(*start, mapping.startAddress, 16) ||
        !parseUnsigned(*end, mapping.endAddress, 16) ||
        mapping.startAddress >= mapping.endAddress ||
        !parseUnsigned(*inode, mapping.inode) ||
        !parseBoolean(*deleted, mapping.deleted) ||
        !parseMappingKind(*kind, mapping.kind)) return ContextParseResult::Malformed;
    mapping.readable = (*permissions)[0] == 'r';
    mapping.writable = (*permissions)[1] == 'w';
    mapping.executable = (*permissions)[2] == 'x';
    if ((*permissions)[0] != 'r' && (*permissions)[0] != '-' ) return ContextParseResult::Malformed;
    if ((*permissions)[1] != 'w' && (*permissions)[1] != '-' ) return ContextParseResult::Malformed;
    if ((*permissions)[2] != 'x' && (*permissions)[2] != '-' ) return ContextParseResult::Malformed;
    if ((*permissions)[3] == 'p') mapping.privateMapping = true;
    else if ((*permissions)[3] == 's') mapping.privateMapping = false;
    else return ContextParseResult::Malformed;
    if (!mapping.executable) return ContextParseResult::Malformed;
    mapping.path = *path == "[anonymous]" ? std::string{} : *path;
    mapping.device = *device;
    if (!executableMappingClassificationValid(mapping)) return ContextParseResult::Malformed;
    return ContextParseResult::Valid;
}

ContextParseResult socketFromObservation(const Observation& observation,
                                         const ProcessInfo& process,
                                         NetworkSocket& socket) {
    const auto protocol = attribute(observation, "protocol");
    const auto local = attribute(observation, "local_endpoint");
    if (!protocol && !local) return ContextParseResult::Absent;
    if (!protocol || !local || protocol->empty() || local->empty()) {
        return ContextParseResult::Malformed;
    }
    socket = {};
    socket.protocol = *protocol;
    socket.localEndpoint = *local;
    const auto remote = attribute(observation, "remote_endpoint");
    const auto state = attribute(observation, "socket_state");
    if (remote) socket.remoteEndpoint = *remote;
    if (state) socket.state = *state;
    const auto inode = attribute(observation, "socket_inode");
    if (inode && !parseUnsigned(*inode, socket.inode)) return ContextParseResult::Malformed;
    const auto socketUid = attribute(observation, "socket_uid");
    if (socketUid && !parseInt(*socketUid, socket.socketUid)) return ContextParseResult::Malformed;
    socket.listening = socket.remoteEndpoint.empty();
    socket.connected = !socket.remoteEndpoint.empty();
    SocketOwner owner;
    owner.pid = process.pid;
    owner.parentPid = process.parentPid;
    owner.uid = process.uid;
    owner.processName = process.name;
    owner.executable = process.exe;
    owner.netNamespace = process.netNamespace;
    owner.cgroup = process.cgroup;
    socket.owners.push_back(std::move(owner));
    return ContextParseResult::Valid;
}

std::string socketIdentity(const NetworkSocket& socket) {
    return socket.protocol + "|" + socket.localEndpoint + "|" +
           socket.remoteEndpoint + "|" + socket.state + "|" +
           std::to_string(socket.inode);
}

std::optional<std::string> archiveFingerprint(const std::string& directory,
                                                const std::vector<fs::path>& segments,
                                                std::string& error) {
    std::ostringstream material;
    const fs::path manifest = fs::path(directory) / "session.json";
    const auto addFile = [&](const fs::path& path) -> bool {
        std::error_code sizeError;
        const std::uintmax_t size = fs::file_size(path, sizeError);
        if (sizeError) {
            error = "could not size archive member while creating a stable replay fingerprint: " +
                    path.string();
            return false;
        }
        const std::string digest = sha256File(path.string());
        if (digest == "unreadable" || digest == "hash-error") {
            error = "could not hash archive member while creating a stable replay fingerprint: " +
                    path.string();
            return false;
        }
        material << path.filename().string() << '\0' << size << '\0' << digest << '\n';
        return true;
    };
    if (!addFile(manifest)) return std::nullopt;
    for (const auto& segment : segments) {
        if (!addFile(segment)) return std::nullopt;
    }
    const std::string content = material.str();
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length = 0U;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) {
        error = "could not allocate archive-fingerprint digest context";
        return std::nullopt;
    }
    bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
              EVP_DigestUpdate(context, content.data(), content.size()) == 1 &&
              EVP_DigestFinal_ex(context, digest, &length) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) {
        error = "could not compute archive replay fingerprint";
        return std::nullopt;
    }
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int index = 0U; index < length; ++index) {
        output << std::setw(2) << static_cast<unsigned int>(digest[index]);
    }
    return output.str();
}

bool archiveSummariesMatch(const ArchiveVerificationResult& left,
                           const ArchiveVerificationResult& right) {
    return left.valid && right.valid &&
           left.rescueVersion == right.rescueVersion && left.host == right.host &&
           left.records == right.records && left.segments == right.segments &&
           left.firstSequence == right.firstSequence &&
           left.lastSequence == right.lastSequence &&
           left.compressedBytes == right.compressedBytes &&
           left.uncompressedBytes == right.uncompressedBytes;
}

} // namespace

FinalizedInvestigationResult investigateFinalizedArchive(
    const std::string& archiveDirectory,
    int pid,
    std::uint64_t startTimeTicks,
    std::size_t historyLimit,
    const FinalizedInvestigationLimits& limits) {
    FinalizedInvestigationResult result;
    if (pid <= 0 || startTimeTicks == 0U || historyLimit == 0U) {
        result.errors.push_back("finalized investigation requires a positive PID, start time, and history limit");
        return result;
    }

    result.archive = verifyObservationArchive(archiveDirectory);
    if (!result.archive.valid) {
        result.errors.push_back("finalized archive verification failed");
        result.errors.insert(result.errors.end(), result.archive.errors.begin(),
                             result.archive.errors.end());
        return result;
    }
    if (result.archive.segments > limits.maximumArchiveSegments) {
        result.errors.push_back("finalized archive exceeds the " +
                                std::to_string(limits.maximumArchiveSegments) +
                                "-segment investigation bound");
        return result;
    }
    if (result.archive.records > limits.maximumArchiveRecords) {
        result.errors.push_back("finalized archive exceeds the " +
                                std::to_string(limits.maximumArchiveRecords) +
                                "-record investigation bound");
        return result;
    }

    std::string enumerationError;
    const auto segments = eventSegments(archiveDirectory, limits.maximumArchiveSegments,
                                        enumerationError);
    if (!enumerationError.empty()) {
        result.errors.push_back(enumerationError);
        return result;
    }
    if (segments.size() != result.archive.segments) {
        result.errors.push_back("finalized archive segment membership changed after verification");
        return result;
    }
    std::string fingerprintError;
    const auto initialFingerprint = archiveFingerprint(archiveDirectory, segments,
                                                       fingerprintError);
    if (!initialFingerprint) {
        result.errors.push_back(fingerprintError);
        return result;
    }

    ProcessInfo process;
    process.pid = pid;
    process.startTimeTicks = startTimeTicks;
    bool metadataAvailable = false;
    std::map<std::string, Finding> findings;
    std::map<std::string, ObservationContext> findingContexts;
    std::map<std::string, IncidentCase> incidents;
    std::vector<Observation> correlationHistory;
    std::vector<Observation> related;
    std::set<std::uint64_t> exactIdentitySequences;
    std::map<std::string, ExecutableMapping> mappings;
    std::map<std::string, NetworkSocket> sockets;
    bool relatedBounded = false;
    std::uint64_t expectedSequence = result.archive.firstSequence;
    std::uint64_t firstIdentitySequence = 0U;
    std::uint64_t lastIdentitySequence = 0U;
    std::time_t finalObservationTime = 0;

    for (const auto& path : segments) {
        gzFile stream = ::gzopen(path.c_str(), "rb");
        if (!stream) {
            result.errors.push_back("could not open finalized archive segment: " + path.string());
            return result;
        }
        std::string line;
        std::string readError;
        bool firstLine = true;
        while (readGzipLine(stream, line, limits.maximumArchiveLineBytes, readError)) {
            if (firstLine) {
                firstLine = false;
                continue;
            }
            if (!line.empty() && line.back() == '\n') line.pop_back();
            if (line.empty()) continue;
            const auto parsed = observationFromJson(line);
            if (!parsed.observation) {
                (void)::gzclose(stream);
                result.errors.push_back("invalid observation in finalized archive: " + parsed.error);
                return result;
            }
            const Observation& observation = *parsed.observation;
            if (observation.sequence != expectedSequence) {
                (void)::gzclose(stream);
                result.errors.push_back("finalized archive changed or lost sequence continuity during replay");
                return result;
            }
            ++expectedSequence;
            ++result.recordsScanned;
            finalObservationTime = observationWallTime(observation);

            replayFinding(observation, findings, findingContexts,
                          limits.maximumReplayedFindings,
                          result.findingReplayBounded);
            correlateObservationBounded(observation, findings, correlationHistory,
                                        incidents, 256U, 120);
            (void)refreshIncidentCases(incidents, findings, finalObservationTime, 300);
            bool correlationBoundedNow = false;
            appendBounded(correlationHistory, observation,
                          limits.maximumCorrelationHistory,
                          correlationBoundedNow);
            result.correlationHistoryBounded = result.correlationHistoryBounded ||
                                               correlationBoundedNow;

            if (observation.pid && *observation.pid == pid &&
                !observationMatchesProcessIdentity(observation, pid, startTimeTicks, true)) {
                ++result.pidOnlyObservationsOmitted;
            }
            if (!observationMatchesProcessIdentity(observation, pid, startTimeTicks, true)) {
                continue;
            }

            ++result.identityObservations;
            exactIdentitySequences.insert(observation.sequence);
            if (firstIdentitySequence == 0U) firstIdentitySequence = observation.sequence;
            lastIdentitySequence = observation.sequence;
            metadataAvailable = updateProcessMetadata(observation, process) || metadataAvailable;
            appendBounded(related, observation, historyLimit, relatedBounded);

            ExecutableMapping mapping;
            const ContextParseResult mappingStatus =
                mappingFromObservation(observation, pid, startTimeTicks, mapping);
            if (mappingStatus == ContextParseResult::Valid) {
                mappings[executableMappingIdentity(mapping)] = mapping;
            } else if (mappingStatus == ContextParseResult::Malformed) {
                ++result.malformedMappingContexts;
            }

            NetworkSocket socket;
            const ContextParseResult socketStatus =
                socketFromObservation(observation, process, socket);
            if (socketStatus == ContextParseResult::Valid) {
                sockets[socketIdentity(socket)] = socket;
            } else if (socketStatus == ContextParseResult::Malformed) {
                ++result.malformedSocketContexts;
            }
        }
        const int closeResult = ::gzclose(stream);
        if (!readError.empty()) {
            result.errors.push_back("finalized archive read stopped: " + readError);
            return result;
        }
        if (closeResult != Z_OK) {
            result.errors.push_back("finalized archive gzip segment did not close cleanly");
            return result;
        }
        if (firstLine) {
            result.errors.push_back("finalized archive segment is empty");
            return result;
        }
    }

    if (result.recordsScanned != result.archive.records ||
        (result.archive.records > 0U && expectedSequence != result.archive.lastSequence + 1U)) {
        result.errors.push_back("finalized archive replay count does not match verified metadata");
        return result;
    }
    const ArchiveVerificationResult postVerification =
        verifyObservationArchive(archiveDirectory);
    if (!archiveSummariesMatch(result.archive, postVerification)) {
        result.errors.push_back("finalized archive changed during investigation replay");
        result.errors.insert(result.errors.end(), postVerification.errors.begin(),
                             postVerification.errors.end());
        return result;
    }
    const auto finalFingerprint = archiveFingerprint(archiveDirectory, segments,
                                                     fingerprintError);
    if (!finalFingerprint || *finalFingerprint != *initialFingerprint) {
        result.errors.push_back(finalFingerprint
            ? "finalized archive bytes changed during investigation replay"
            : fingerprintError);
        return result;
    }
    if (result.identityObservations == 0U) {
        result.errors.push_back("the finalized archive contains no observation for the requested exact PID/start-time identity");
        return result;
    }

    CollectorSnapshot snapshot;
    snapshot.processes.emplace(pid, process);
    for (const auto& [identity, mapping] : mappings) {
        (void)identity;
        snapshot.memoryMaps.records.push_back(mapping);
    }
    for (const auto& [identity, socket] : sockets) {
        (void)identity;
        snapshot.sockets.records.push_back(socket);
    }

    InvestigationLimits investigationLimits = limits.investigation;
    investigationLimits.maximumObservations = historyLimit;
    result.investigation = buildProcessInvestigation(
        snapshot, pid, startTimeTicks, findings, findingContexts, incidents,
        related, investigationLimits, &exactIdentitySequences);
    result.investigation.historicalArchive = true;
    result.investigation.historicalMetadataAvailable = metadataAvailable;
    result.investigation.processPresent = false;
    result.investigation.archiveDirectory = archiveDirectory;
    result.investigation.archiveRescueVersion = result.archive.rescueVersion;
    result.investigation.archiveHost = result.archive.host;
    result.investigation.archiveRecords = result.archive.records;
    result.investigation.archiveSegments = result.archive.segments;
    result.investigation.archiveFirstSequence = result.archive.firstSequence;
    result.investigation.archiveLastSequence = result.archive.lastSequence;
    result.investigation.archiveRecordsScanned = result.recordsScanned;
    result.investigation.identityObservationCount = result.identityObservations;
    result.investigation.firstIdentitySequence = firstIdentitySequence;
    result.investigation.lastIdentitySequence = lastIdentitySequence;
    result.investigation.pidOnlyObservationsOmitted += result.pidOnlyObservationsOmitted;
    result.investigation.observationsTruncated =
        result.investigation.observationsTruncated || relatedBounded;
    result.investigation.historyStatus =
        "verified finalized archive; replayed " +
        std::to_string(result.recordsScanned) + " contiguous observations";

    result.omissions.push_back(
        "Finalized replay does not assert that the process, mappings, or sockets still exist.");
    result.omissions.push_back(
        "Historical ancestry is omitted when parent PID plus parent start-time identity was not recorded.");
    result.omissions.push_back(
        "Mapping and socket rows are exact-identity observation contexts, not a reconstructed final snapshot.");
    result.omissions.push_back(
        "Archive sequence numbers are not claimed as signed evidence membership without an explicit evidence index.");
    if (!metadataAvailable) {
        result.omissions.push_back(
            "No enriched process metadata was preserved for the requested exact identity.");
    }
    if (result.findingReplayBounded) {
        result.omissions.push_back(
            "Finding-state replay reached its configured bound; active finding state may be incomplete.");
    }
    if (result.correlationHistoryBounded) {
        result.omissions.push_back(
            "Correlation history used a bounded rolling window; old cross-record correlations may be omitted.");
    }
    if (result.malformedMappingContexts > 0U) {
        result.omissions.push_back(
            std::to_string(result.malformedMappingContexts) +
            " malformed executable-mapping context(s) were rejected.");
    }
    if (result.malformedSocketContexts > 0U) {
        result.omissions.push_back(
            std::to_string(result.malformedSocketContexts) +
            " malformed socket context(s) were rejected.");
    }
    result.investigation.coverageNotes = result.omissions;
    result.valid = true;
    return result;
}

} // namespace rescue
