#include "rescue/investigation_command.hpp"

#include "rescue/collector_protocol.hpp"
#include "rescue/correlation.hpp"
#include "rescue/finalized_investigation.hpp"
#include "rescue/investigation.hpp"
#include "rescue/observation.hpp"
#include "rescue/runtime.hpp"
#include "rescue/watch_session.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

constexpr std::size_t kMaximumArchiveRecordsScanned = 250000U;
constexpr std::size_t kMaximumArchiveSegments = 4096U;
constexpr std::size_t kMaximumCorrelationHistory = 8192U;
constexpr std::size_t kMaximumReplayedFindings = 10000U;
constexpr std::size_t kMaximumArchiveLineBytes = 2U * 1024U * 1024U;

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

std::vector<fs::path> eventSegments(const std::string& directory, std::string& error) {
    std::vector<fs::path> result;
    std::error_code filesystemError;
    if (!fs::is_directory(directory, filesystemError) || filesystemError) {
        error = "watch archive is not a readable directory";
        return result;
    }
    for (fs::directory_iterator iterator(directory,
                                         fs::directory_options::skip_permission_denied,
                                         filesystemError), end;
         iterator != end && !filesystemError; iterator.increment(filesystemError)) {
        std::error_code typeError;
        const fs::file_status status = iterator->symlink_status(typeError);
        if (typeError || fs::is_symlink(status) || !fs::is_regular_file(status) ||
            !hasEventSegmentName(iterator->path())) continue;
        if (result.size() >= kMaximumArchiveSegments) {
            error = "active watch archive exceeds the investigation segment limit";
            return {};
        }
        result.push_back(iterator->path());
    }
    if (filesystemError) {
        error = "could not enumerate watch archive: " + filesystemError.message();
        return {};
    }
    std::sort(result.begin(), result.end());
    return result;
}

bool readGzipLine(gzFile stream, std::string& line, std::string& error) {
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
        if (line.size() > kMaximumArchiveLineBytes) {
            error = "archive observation exceeds the investigation safety limit";
            return false;
        }
    }
}

std::optional<WatchSessionDescriptor> selectWatch(const std::string& requested,
                                                   std::string& status) {
    std::string error;
    const auto sessions = discoverPersistentWatches(error);
    if (!error.empty()) {
        status = "watch discovery unavailable: " + error;
        return std::nullopt;
    }
    if (sessions.empty()) {
        status = "no active watch history available";
        return std::nullopt;
    }
    if (requested.empty()) {
        if (sessions.size() == 1U) return sessions.front();
        status = "multiple watches exist; specify --session SESSION_ID";
        return std::nullopt;
    }
    std::vector<WatchSessionDescriptor> matches;
    for (const auto& session : sessions) {
        if (session.sessionId == requested || session.sessionId.rfind(requested, 0U) == 0U) {
            matches.push_back(session);
        }
    }
    if (matches.size() == 1U) return matches.front();
    status = matches.empty() ? "requested active watch was not found"
                             : "session prefix is ambiguous";
    return std::nullopt;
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
                   bool& bounded) {
    const auto key = observation.attributes.find("finding_key");
    const auto state = observation.attributes.find("finding_state");
    if (key == observation.attributes.end() || state == observation.attributes.end() ||
        key->second.empty()) return;
    const std::time_t timestamp = observationWallTime(observation);
    if (state->second == "active") {
        auto existing = findings.find(key->second);
        if (existing == findings.end()) {
            if (findings.size() >= kMaximumReplayedFindings) {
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

void appendBounded(std::vector<Observation>& observations, const Observation& observation,
                   std::size_t maximum) {
    if (maximum == 0U) return;
    if (observations.size() >= maximum) observations.erase(observations.begin());
    observations.push_back(observation);
}

bool loadWatchHistory(const WatchSessionDescriptor& session,
                      int pid, std::uint64_t startTimeTicks,
                      std::size_t retainedLimit,
                      std::map<std::string, Finding>& findings,
                      std::map<std::string, ObservationContext>& findingContexts,
                      std::map<std::string, IncidentCase>& incidents,
                      std::vector<Observation>& related,
                      std::set<std::uint64_t>& exactIdentitySequences,
                      std::string& status) {
    std::string error;
    const auto segments = eventSegments(session.archiveDirectory, error);
    if (segments.empty()) {
        status = error.empty() ? "watch archive has no flushed segments yet" : error;
        return false;
    }

    std::vector<Observation> correlationHistory;
    std::size_t parsedRecords = 0U;
    bool scanBounded = false;
    bool findingBounded = false;
    bool activeTailIncomplete = false;
    for (const auto& path : segments) {
        gzFile stream = ::gzopen(path.c_str(), "rb");
        if (!stream) {
            status = "could not open watch archive segment: " + path.string();
            return false;
        }
        std::string line;
        bool firstLine = true;
        while (readGzipLine(stream, line, error)) {
            if (firstLine) {
                firstLine = false;
                continue;
            }
            if (!line.empty() && line.back() == '\n') line.pop_back();
            if (line.empty()) continue;
            if (parsedRecords >= kMaximumArchiveRecordsScanned) {
                scanBounded = true;
                break;
            }
            const auto parsed = observationFromJson(line);
            if (!parsed.observation) {
                (void)::gzclose(stream);
                status = "invalid observation in active watch archive: " + parsed.error;
                return false;
            }
            const Observation& observation = *parsed.observation;
            ++parsedRecords;
            replayFinding(observation, findings, findingContexts, findingBounded);
            correlateObservationBounded(observation, findings, correlationHistory, incidents,
                                        256U, 120);
            (void)refreshIncidentCases(incidents, findings,
                                       observationWallTime(observation), 300);
            appendBounded(correlationHistory, observation, kMaximumCorrelationHistory);
            if (observationMatchesProcessIdentity(observation, pid, startTimeTicks, true)) {
                exactIdentitySequences.insert(observation.sequence);
                appendBounded(related, observation, retainedLimit);
            }
        }
        if (!error.empty()) {
            if (error.find("unexpected end of file") != std::string::npos) {
                activeTailIncomplete = true;
                error.clear();
            } else {
                (void)::gzclose(stream);
                status = "active watch archive read stopped: " + error;
                return false;
            }
        }
        const int closeResult = ::gzclose(stream);
        if (closeResult != Z_OK && !activeTailIncomplete) {
            status = "active watch archive read could not close a gzip segment";
            return false;
        }
        if (scanBounded || activeTailIncomplete) break;
    }
    status = "loaded " + std::to_string(parsedRecords) +
        " flushed archive observations from active watch";
    if (scanBounded) status += "; scan limit reached";
    if (findingBounded) status += "; finding replay limit reached";
    if (activeTailIncomplete) status += "; active gzip tail is incomplete, so only flushed complete records are shown";
    return true;
}

bool collectSnapshot(const Options& options, CollectorSnapshot& snapshot,
                     std::string& source, std::string& error) {
    if (options.collectorMode != CollectorMode::Direct) {
        CollectorClient client(options.collectorSocketPath, options.collectorMaxFrameBytes,
                               options.allowUnprivilegedCollector);
        if (client.requestSnapshot(snapshot, error)) {
            source = "privileged collector socket";
            return true;
        }
        if (options.collectorMode == CollectorMode::Socket || options.requireCollector) return false;
    }

    CollectorSessionState session;
    session.sessionId = "investigation-direct";
    session.startedUnixMs = static_cast<std::int64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(
            WallClock::now().time_since_epoch()).count());
    session.startedMonotonic = Clock::now();
    snapshot = collectSystemSnapshot(1U, session);
    source = "direct in-process fallback (coverage may be reduced)";
    error.clear();
    return true;
}

} // namespace

int executeInvestigationCommand(const ParseResult& parsed) {
    if (!parsed.investigation.archiveDirectory.empty()) {
        const FinalizedInvestigationResult finalized = investigateFinalizedArchive(
            parsed.investigation.archiveDirectory,
            parsed.investigation.pid,
            parsed.investigation.startTimeTicks,
            parsed.investigation.historyLimit);
        if (!finalized.valid) {
            std::cerr << "Finalized process investigation failed:\n";
            for (const auto& error : finalized.errors) {
                std::cerr << "  - " << error << '\n';
            }
            return 2;
        }
        std::cout << formatProcessInvestigation(finalized.investigation);
        return 0;
    }
    CollectorSnapshot snapshot;
    std::string source;
    std::string error;
    if (!collectSnapshot(parsed.options, snapshot, source, error)) {
        std::cerr << "Process investigation could not obtain a collector snapshot: "
                  << error << '\n';
        return 2;
    }

    const auto process = snapshot.processes.find(parsed.investigation.pid);
    if (process == snapshot.processes.end()) {
        std::cerr << "PID " << parsed.investigation.pid
                  << " is not present in the current process snapshot.\n";
        return 2;
    }
    const std::uint64_t startTimeTicks = process->second.startTimeTicks;
    if (parsed.investigation.startTimeTicks > 0U &&
        parsed.investigation.startTimeTicks != startTimeTicks) {
        std::cerr << "PID " << parsed.investigation.pid
                  << " exists, but its current start_time_ticks " << startTimeTicks
                  << " does not match the requested identity "
                  << parsed.investigation.startTimeTicks << ".\n";
        return 2;
    }

    std::map<std::string, Finding> findings;
    std::map<std::string, ObservationContext> findingContexts;
    std::map<std::string, IncidentCase> incidents;
    std::vector<Observation> observations;
    std::set<std::uint64_t> exactIdentitySequences;
    std::string historyStatus;
    const auto session = selectWatch(parsed.investigation.sessionId, historyStatus);
    if (session) {
        (void)loadWatchHistory(*session, parsed.investigation.pid, startTimeTicks,
                               parsed.investigation.historyLimit, findings,
                               findingContexts, incidents, observations,
                               exactIdentitySequences, historyStatus);
    }

    InvestigationLimits limits;
    limits.maximumObservations = parsed.investigation.historyLimit;
    ProcessInvestigation investigation = buildProcessInvestigation(
        snapshot, parsed.investigation.pid, startTimeTicks, findings,
        findingContexts, incidents, observations, limits,
        &exactIdentitySequences);
    investigation.historyStatus = historyStatus;
    if (session) {
        investigation.watchSessionId = session->sessionId;
        investigation.archiveDirectory = session->archiveDirectory;
    }

    std::cout << "Snapshot source: " << source << '\n'
              << "Collector session: " << snapshot.collectorSessionId << '\n'
              << formatProcessInvestigation(investigation);
    return 0;
}

} // namespace rescue
