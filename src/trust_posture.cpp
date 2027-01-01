#include "rescue/trust_posture.hpp"

#include "rescue/observation.hpp"
#include "rescue/collector_protocol.hpp"
#include "rescue/systemd_integrity.hpp"
#include "rescue/util.hpp"
#include "rescue/version.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fcntl.h>
#include <grp.h>
#include <iomanip>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;
constexpr std::size_t kMaximumFactTextBytes = 16U * 1024U;
constexpr std::size_t kMaximumCollectorEpochs = 64U;

struct LiveFact {
    TrustFactState state{TrustFactState::Unknown};
    std::string value;
    std::string source;
    std::string detail;
};

std::string modeString(mode_t mode) {
    std::ostringstream output;
    output << '0' << std::oct << (mode & 07777U) << std::dec;
    return output.str();
}

std::optional<std::string> boundedFirstLine(const std::string& path, std::string& detail) {
    const int descriptor = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        detail = std::strerror(errno);
        return std::nullopt;
    }
    struct stat status{};
    if (::fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode)) {
        detail = "not a regular no-follow file";
        (void)::close(descriptor);
        return std::nullopt;
    }
    std::array<char, kMaximumFactTextBytes + 1U> bytes{};
    std::size_t used = 0U;
    while (used < bytes.size()) {
        const ssize_t count = ::read(descriptor, bytes.data() + used, bytes.size() - used);
        if (count < 0) {
            if (errno == EINTR) continue;
            detail = std::strerror(errno);
            (void)::close(descriptor);
            return std::nullopt;
        }
        if (count == 0) break;
        used += static_cast<std::size_t>(count);
        const auto newline = std::find(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(used), '\n');
        if (newline != bytes.begin() + static_cast<std::ptrdiff_t>(used)) {
            used = static_cast<std::size_t>(newline - bytes.begin());
            break;
        }
    }
    (void)::close(descriptor);
    if (used == 0U) {
        detail = "empty";
        return std::nullopt;
    }
    if (used > kMaximumFactTextBytes) {
        detail = "line exceeds bounded fact size";
        return std::nullopt;
    }
    const auto nul = std::find(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(used), '\0');
    if (nul != bytes.begin() + static_cast<std::ptrdiff_t>(used)) {
        used = static_cast<std::size_t>(nul - bytes.begin());
    }
    if (used == 0U) {
        detail = "empty";
        return std::nullopt;
    }
    return trim(std::string(bytes.data(), used));
}

LiveFact textFact(const std::string& path) {
    LiveFact fact;
    fact.source = path;
    std::string detail;
    const auto value = boundedFirstLine(path, detail);
    if (!value) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = detail;
        return fact;
    }
    fact.state = TrustFactState::Observed;
    fact.value = *value;
    return fact;
}

LiveFact secureBootFact() {
    LiveFact fact;
    const fs::path directory("/sys/firmware/efi/efivars");
    fact.source = directory.string() + "/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
    std::error_code ec;
    if (!fs::is_directory(directory, ec) || ec) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = "efivarfs directory unavailable";
        return fact;
    }
    const int descriptor = ::open(fact.source.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = "SecureBoot efivar unavailable";
        return fact;
    }
    struct stat status{};
    if (::fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode)) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = "SecureBoot efivar is not a regular no-follow file";
        (void)::close(descriptor);
        return fact;
    }
    std::array<unsigned char, 8U> bytes{};
    std::size_t used = 0U;
    while (used < bytes.size()) {
        const ssize_t count = ::read(descriptor, bytes.data() + used, bytes.size() - used);
        if (count < 0) {
            if (errno == EINTR) continue;
            fact.state = TrustFactState::Unknown;
            fact.detail = "SecureBoot efivar read failed";
            (void)::close(descriptor);
            return fact;
        }
        if (count == 0) break;
        used += static_cast<std::size_t>(count);
    }
    (void)::close(descriptor);
    if (used < 5U) {
        fact.state = TrustFactState::Unknown;
        fact.detail = "SecureBoot efivar is shorter than attributes plus value";
        return fact;
    }
    if (bytes[4] == 0U) {
        fact.state = TrustFactState::Observed;
        fact.value = "disabled";
    } else if (bytes[4] == 1U) {
        fact.state = TrustFactState::Observed;
        fact.value = "enabled";
    } else {
        fact.state = TrustFactState::Unknown;
        fact.value = std::to_string(static_cast<unsigned int>(bytes[4]));
        fact.detail = "SecureBoot efivar contains a non-boolean value";
    }
    return fact;
}

LiveFact imaFact() {
    LiveFact fact;
    fact.source = "/sys/kernel/security/integrity/ima/ascii_runtime_measurements";
    const int descriptor = ::open(fact.source.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (descriptor < 0) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = "IMA measurement interface unavailable or unreadable";
        return fact;
    }
    struct stat status{};
    if (::fstat(descriptor, &status) != 0 || !S_ISREG(status.st_mode)) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = "IMA measurement interface is not a regular no-follow file";
        (void)::close(descriptor);
        return fact;
    }
    (void)::close(descriptor);
    fact.state = TrustFactState::Observed;
    fact.value = "measurement-interface-present";
    fact.detail = "presence only; measurement list contents were not consumed";
    return fact;
}

LiveFact rescueBinaryFact() {
    LiveFact fact;
    fact.source = "/proc/self/exe";
    const std::string resolvedPath = readLink(fact.source);
    const std::string digest = sha256File(fact.source);
    if (digest == "unreadable" || digest == "hash-error") {
        fact.state = TrustFactState::Unavailable;
        fact.value = resolvedPath;
        fact.detail = "running Rescue executable could not be hashed through /proc/self/exe";
        return fact;
    }
    fact.state = TrustFactState::Observed;
    fact.value = digest;
    fact.detail = "SHA-256 of the currently running Rescue executable via /proc/self/exe";
    if (!resolvedPath.empty()) fact.detail += ";resolved_path=" + resolvedPath;
    return fact;
}

LiveFact systemdLifecycleFact(const std::string& executablePath) {
    LiveFact fact;
    fact.source = "systemd unit/drop-in files";
    if (executablePath.empty()) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = "running Rescue executable path is unavailable";
        return fact;
    }
    const fs::path bindir = fs::path(executablePath).parent_path();
    const auto report = inspectSystemdIntegrity("/", bindir.string());
    if (!report.serviceUnitFound && !report.socketUnitFound) {
        fact.state = TrustFactState::Unavailable;
        fact.value = "not-installed";
        fact.detail = "packaged Rescue systemd service/socket were not found";
        return fact;
    }
    fact.value = report.valid() ? "valid" : "degraded";
    fact.state = report.valid() ? TrustFactState::Observed : TrustFactState::Degraded;
    std::ostringstream detail;
    detail << "service=" << (report.serviceUnitFound ? report.unitPath : "missing")
           << ";socket=" << (report.socketUnitFound ? report.socketUnitPath : "missing")
           << ";effective_exec=" << report.effectiveExecStart;
    if (!report.errors.empty()) detail << ";errors=" << report.errors.size();
    if (report.hasKnownLegacyConflict) detail << ";legacy-conflict=true";
    if (report.hasUnknownConflict) detail << ";unknown-conflict=true";
    fact.detail = detail.str();
    return fact;
}

LiveFact pathMetadataFact(const std::string& path, mode_t expectedMode, bool socketExpected) {
    LiveFact fact;
    fact.source = path;
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        fact.state = TrustFactState::Unavailable;
        fact.detail = std::strerror(errno);
        return fact;
    }
    const bool typeOk = socketExpected ? S_ISSOCK(status.st_mode) : S_ISDIR(status.st_mode);
    const group* rescueGroup = ::getgrnam("rescue");
    const bool groupKnown = rescueGroup != nullptr;
    const bool metadataOk = typeOk && status.st_uid == 0U &&
        (status.st_mode & 07777U) == expectedMode &&
        (!groupKnown || status.st_gid == rescueGroup->gr_gid);
    std::ostringstream value;
    value << "type=" << (S_ISSOCK(status.st_mode) ? "socket" :
                         (S_ISDIR(status.st_mode) ? "directory" : "other"))
          << ";mode=" << modeString(status.st_mode)
          << ";uid=" << status.st_uid << ";gid=" << status.st_gid;
    fact.value = value.str();
    fact.state = metadataOk ? TrustFactState::Observed : TrustFactState::Degraded;
    if (!groupKnown) {
        fact.detail = "rescue group lookup unavailable; UID/mode/type checked, group ID not asserted";
    } else if (!metadataOk) {
        fact.detail = "metadata differs from packaged runtime contract";
    }
    return fact;
}

void emitFact(std::map<std::string, std::string>& attributes,
              const std::string& id, const LiveFact& fact) {
    const std::string base = "trust_" + id + "_";
    attributes[base + "status"] = trustFactStateName(fact.state);
    attributes[base + "value"] = fact.value;
    attributes[base + "source"] = fact.source;
    attributes[base + "detail"] = fact.detail;
}

bool readGzipLine(gzFile stream, std::string& line, std::size_t maximumBytes, std::string& error) {
    line.clear();
    char buffer[16384];
    while (true) {
        char* result = ::gzgets(stream, buffer, static_cast<int>(sizeof(buffer)));
        if (!result) {
            int code = Z_OK;
            const char* message = ::gzerror(stream, &code);
            if (code != Z_OK && code != Z_STREAM_END) {
                error = std::string("gzip read failure: ") + (message ? message : "unknown zlib error");
                return false;
            }
            return !line.empty();
        }
        line += buffer;
        if (!line.empty() && line.back() == '\n') return true;
        if (line.size() > maximumBytes) {
            error = "trust-posture archive observation exceeds configured line bound";
            return false;
        }
    }
}

std::vector<fs::path> archiveSegments(const std::string& directory, std::size_t maximum,
                                      std::string& error) {
    std::vector<fs::path> result;
    std::error_code ec;
    for (fs::directory_iterator iterator(directory, fs::directory_options::skip_permission_denied, ec), end;
         !ec && iterator != end; iterator.increment(ec)) {
        const std::string name = iterator->path().filename().string();
        if (name.rfind("events-", 0U) != 0U || name.size() != 22U ||
            name.substr(name.size() - 9U) != ".jsonl.gz") continue;
        struct stat status{};
        if (::lstat(iterator->path().c_str(), &status) != 0 || S_ISLNK(status.st_mode) ||
            !S_ISREG(status.st_mode)) {
            error = "trust-posture archive member is not a regular no-follow file";
            return {};
        }
        result.push_back(iterator->path());
        if (result.size() > maximum) {
            error = "trust-posture archive exceeds configured segment bound";
            return {};
        }
    }
    if (ec) {
        error = "could not enumerate trust-posture archive: " + ec.message();
        return {};
    }
    std::sort(result.begin(), result.end());
    return result;
}

bool captureArchiveByteState(const std::string& directory, const std::vector<fs::path>& segments,
                             std::string& sessionHash,
                             std::vector<std::pair<std::string, std::string>>& segmentHashes,
                             std::string& error) {
    const fs::path sessionPath = fs::path(directory) / "session.json";
    struct stat sessionStatus{};
    if (::lstat(sessionPath.c_str(), &sessionStatus) != 0 || S_ISLNK(sessionStatus.st_mode) ||
        !S_ISREG(sessionStatus.st_mode)) {
        error = "trust-posture session manifest is not a regular no-follow file";
        return false;
    }
    sessionHash = sha256File(sessionPath.string());
    if (sessionHash == "unreadable" || sessionHash == "hash-error") {
        error = "could not fingerprint trust-posture session manifest";
        return false;
    }
    segmentHashes.clear();
    segmentHashes.reserve(segments.size());
    for (const auto& path : segments) {
        const std::string digest = sha256File(path.string());
        if (digest == "unreadable" || digest == "hash-error") {
            error = "could not fingerprint trust-posture archive segment";
            return false;
        }
        segmentHashes.emplace_back(path.filename().string(), digest);
    }
    return true;
}

bool archiveSummariesMatch(const ArchiveVerificationResult& left,
                           const ArchiveVerificationResult& right) {
    return left.valid && right.valid && left.rescueVersion == right.rescueVersion &&
           left.host == right.host && left.records == right.records &&
           left.segments == right.segments && left.firstSequence == right.firstSequence &&
           left.lastSequence == right.lastSequence &&
           left.compressedBytes == right.compressedBytes &&
           left.uncompressedBytes == right.uncompressedBytes;
}

std::optional<std::string> attribute(const Observation& observation, const std::string& key) {
    const auto found = observation.attributes.find(key);
    if (found == observation.attributes.end()) return std::nullopt;
    return found->second;
}

std::optional<std::int64_t> signedInteger(const std::string& value) {
    try {
        std::size_t consumed = 0U;
        const long long parsed = std::stoll(value, &consumed, 10);
        if (consumed != value.size()) return std::nullopt;
        return static_cast<std::int64_t>(parsed);
    } catch (...) {
        return std::nullopt;
    }
}

TrustFactState trustStateFromName(const std::string& value) {
    if (value == "observed") return TrustFactState::Observed;
    if (value == "degraded") return TrustFactState::Degraded;
    if (value == "unavailable") return TrustFactState::Unavailable;
    return TrustFactState::Unknown;
}

void appendRecordedFacts(const Observation& observation, TrustPostureReport& report) {
    static const std::array<const char*, 12U> ids{{
        "kernel_taint", "lsm", "lockdown", "secure_boot", "ima", "apparmor_profile",
        "rescue_binary", "systemd_lifecycle", "runtime_directory", "collector_socket",
        "collector_identity", "collector_protocol"}};
    for (const char* rawId : ids) {
        const std::string id(rawId);
        const std::string base = "trust_" + id + "_";
        const auto status = attribute(observation, base + "status");
        if (!status) continue;
        TrustFact fact;
        fact.id = id;
        fact.state = trustStateFromName(*status);
        fact.value = attribute(observation, base + "value").value_or("");
        fact.source = attribute(observation, base + "source").value_or("");
        fact.detail = attribute(observation, base + "detail").value_or("");
        report.facts.push_back(std::move(fact));
    }
}

void addFirstCoverageEpoch(const CoverageLedger& coverage, const std::string& domain,
                           TrustPostureReport& report) {
    for (const auto& interval : coverage.intervals) {
        if (interval.domain != domain) continue;
        if (interval.state != CoverageState::Complete && interval.state != CoverageState::Reconciled) continue;
        report.sensorEpochs.push_back({"coverage-" + domain, interval.firstSequence,
                                      std::string("first defensible ") + coverageStateName(interval.state) +
                                          " interval: " + interval.reason});
        return;
    }
}

} // namespace

const char* trustFactStateName(TrustFactState state) {
    switch (state) {
        case TrustFactState::Observed: return "observed";
        case TrustFactState::Degraded: return "degraded";
        case TrustFactState::Unavailable: return "unavailable";
        case TrustFactState::Unknown: return "unknown";
    }
    return "unknown";
}

std::map<std::string, std::string> collectLiveTrustPostureAttributes(
    const TrustPostureLiveContext& context) {
    std::map<std::string, std::string> attributes;
    attributes["trust_schema"] = "1";
    attributes["rescue_version"] = kVersion;

    const LiveFact boot = textFact("/proc/sys/kernel/random/boot_id");
    attributes["boot_id"] = boot.value;

    emitFact(attributes, "kernel_taint", textFact("/proc/sys/kernel/tainted"));
    emitFact(attributes, "lsm", textFact("/sys/kernel/security/lsm"));
    emitFact(attributes, "lockdown", textFact("/sys/kernel/security/lockdown"));
    emitFact(attributes, "secure_boot", secureBootFact());
    emitFact(attributes, "ima", imaFact());
    emitFact(attributes, "apparmor_profile", textFact("/proc/self/attr/current"));

    const LiveFact binary = rescueBinaryFact();
    emitFact(attributes, "rescue_binary", binary);
    emitFact(attributes, "systemd_lifecycle", systemdLifecycleFact(readLink("/proc/self/exe")));
    emitFact(attributes, "runtime_directory", pathMetadataFact("/run/rescue", 0750U, false));
    emitFact(attributes, "collector_socket", pathMetadataFact(context.collectorSocketPath, 0660U, true));

    LiveFact collector;
    collector.source = "collector protocol/session metadata";
    if (!context.collectorSessionId.empty()) {
        collector.state = context.collectorPeerVerified && context.collectorPeerUid == 0
            ? TrustFactState::Observed : TrustFactState::Degraded;
        collector.value = context.collectorSessionId;
        collector.detail = "runtime_mode=" + context.collectorRuntimeMode +
            ";peer_verified=" + (context.collectorPeerVerified ? std::string("true") : std::string("false")) +
            ";peer_uid=" + std::to_string(context.collectorPeerUid) +
            ";started_unix_ms=" + std::to_string(context.collectorStartedUnixMs);
    } else {
        collector.state = TrustFactState::Unavailable;
        collector.value = context.collectorRuntimeMode;
        collector.detail = "collector session identity unavailable";
    }
    emitFact(attributes, "collector_identity", collector);

    LiveFact protocol;
    protocol.state = TrustFactState::Observed;
    protocol.source = "compiled collector protocol contract";
    protocol.value = std::to_string(kCollectorProtocolVersion);
    protocol.detail = "RSCA";
    emitFact(attributes, "collector_protocol", protocol);

    attributes["trust_semantics"] = "observable-facts-not-root-of-trust";
    return attributes;
}

TrustPostureReport buildTrustPostureReport(const std::string& archiveDirectory,
                                           const CoverageLimits& limits) {
    TrustPostureReport report;
    report.archive = verifyObservationArchive(archiveDirectory);
    if (!report.archive.valid) {
        report.errors.push_back("finalized archive verification failed");
        report.errors.insert(report.errors.end(), report.archive.errors.begin(), report.archive.errors.end());
        return report;
    }

    const CoverageLedger coverage = buildCoverageLedger(archiveDirectory, limits);
    if (!coverage.valid) {
        report.errors.push_back("Coverage Ledger could not be constructed for Sensor Epoch analysis");
        report.errors.insert(report.errors.end(), coverage.errors.begin(), coverage.errors.end());
        return report;
    }

    report.sensorEpochs.push_back({"watch-archive-start", report.archive.firstSequence,
                                  "first finalized archive observation"});
    addFirstCoverageEpoch(coverage, "archive", report);
    addFirstCoverageEpoch(coverage, "process-identity", report);
    addFirstCoverageEpoch(coverage, "network", report);
    addFirstCoverageEpoch(coverage, "filesystem-watch", report);

    bool processChallengeEpoch = false;
    bool filesystemChallengeEpoch = false;
    for (const auto& challenge : coverage.challenges) {
        if (challenge.status != "success") continue;
        if (!processChallengeEpoch && challenge.templateName == "process-loopback-udp-v1" &&
            challenge.processObserved && challenge.networkObserved) {
            report.sensorEpochs.push_back({"challenge-process-network", challenge.resultSequence,
                                          "first successful process/network active coverage challenge"});
            processChallengeEpoch = true;
        }
        if (!filesystemChallengeEpoch && challenge.templateName == "tmpfs-file-lifecycle-v1" &&
            challenge.filesystemObserved) {
            report.sensorEpochs.push_back({"challenge-filesystem-watch", challenge.resultSequence,
                                          "first successful tmpfs/filesystem active coverage challenge"});
            filesystemChallengeEpoch = true;
        }
    }

    std::string segmentError;
    const auto segments = archiveSegments(archiveDirectory, limits.maximumArchiveSegments, segmentError);
    if (!segmentError.empty() || segments.size() != report.archive.segments) {
        report.errors.push_back(segmentError.empty() ? "archive segment membership changed during posture replay"
                                                     : segmentError);
        return report;
    }
    std::string initialSessionHash;
    std::vector<std::pair<std::string, std::string>> initialSegmentHashes;
    std::string fingerprintError;
    if (!captureArchiveByteState(archiveDirectory, segments, initialSessionHash,
                                 initialSegmentHashes, fingerprintError)) {
        report.errors.push_back(fingerprintError);
        return report;
    }

    std::set<std::string> collectorSessions;
    std::uint64_t expectedSequence = report.archive.firstSequence;
    for (const auto& path : segments) {
        gzFile stream = ::gzopen(path.c_str(), "rb");
        if (!stream) {
            report.errors.push_back("could not open archive segment during posture replay");
            return report;
        }
        bool header = true;
        std::string line;
        std::string readError;
        while (readGzipLine(stream, line, limits.maximumArchiveLineBytes, readError)) {
            if (header) { header = false; continue; }
            if (!line.empty() && line.back() == '\n') line.pop_back();
            if (line.empty()) continue;
            const auto parsed = observationFromJson(line);
            if (!parsed.observation) {
                (void)::gzclose(stream);
                report.errors.push_back("posture replay observation parse failed: " + parsed.error);
                return report;
            }
            const Observation& observation = *parsed.observation;
            if (observation.sequence != expectedSequence) {
                (void)::gzclose(stream);
                report.errors.push_back("posture replay sequence continuity failed");
                return report;
            }
            ++expectedSequence;

            if (observation.source == "trust-posture" &&
                attribute(observation, "trust_schema").value_or("") == "1") {
                const ArchiveVerificationResult postVerification = verifyObservationArchive(archiveDirectory);
    if (!archiveSummariesMatch(report.archive, postVerification)) {
        report.errors.push_back("archive changed during Trust Posture / Sensor Epoch replay");
        report.errors.insert(report.errors.end(), postVerification.errors.begin(),
                             postVerification.errors.end());
        return report;
    }
    std::string finalSegmentError;
    const auto finalSegments = archiveSegments(archiveDirectory, limits.maximumArchiveSegments,
                                               finalSegmentError);
    if (!finalSegmentError.empty() || finalSegments != segments) {
        report.errors.push_back(finalSegmentError.empty()
            ? "archive segment membership changed during Trust Posture / Sensor Epoch replay"
            : finalSegmentError);
        return report;
    }
    std::string finalSessionHash;
    std::vector<std::pair<std::string, std::string>> finalSegmentHashes;
    if (!captureArchiveByteState(archiveDirectory, finalSegments, finalSessionHash,
                                 finalSegmentHashes, fingerprintError)) {
        report.errors.push_back(fingerprintError);
        return report;
    }
    if (finalSessionHash != initialSessionHash || finalSegmentHashes != initialSegmentHashes) {
        report.errors.push_back("archive bytes changed during Trust Posture / Sensor Epoch replay");
        return report;
    }

    if (!report.recordedSnapshot) {
                    report.recordedSnapshot = true;
                    report.bootId = attribute(observation, "boot_id").value_or("");
                    appendRecordedFacts(observation, report);
                    report.sensorEpochs.push_back({"trust-posture-snapshot", observation.sequence,
                                                  "first recorded Trust Posture snapshot"});
                } else {
                    report.notes.push_back("additional Trust Posture snapshot observed at sequence " +
                                           std::to_string(observation.sequence));
                }
            }

            const auto sessionId = attribute(observation, "collector_session_id");
            if (sessionId && !sessionId->empty() && collectorSessions.insert(*sessionId).second) {
                if (report.collectorEpochs.size() >= kMaximumCollectorEpochs) {
                    (void)::gzclose(stream);
                    report.errors.push_back("collector epoch count exceeds the bounded posture limit");
                    return report;
                }
                CollectorEpoch epoch;
                epoch.sessionId = *sessionId;
                epoch.firstSequence = observation.sequence;
                epoch.state = attribute(observation, "state").value_or("observed");
                if (const auto started = attribute(observation, "collector_started_unix_ms")) {
                    epoch.startedUnixMs = signedInteger(*started).value_or(0);
                }
                report.collectorEpochs.push_back(std::move(epoch));
            }
        }
        const int closeResult = ::gzclose(stream);
        if (!readError.empty() || closeResult != Z_OK) {
            report.errors.push_back(!readError.empty() ? readError : "gzip close failed during posture replay");
            return report;
        }
    }

    if (!report.recordedSnapshot) {
        TrustFact missing;
        missing.id = "trust_posture_recorded";
        missing.state = TrustFactState::Unavailable;
        missing.source = "archive observations";
        missing.detail = "archive predates or lacks a recorded Trust Posture snapshot";
        report.facts.push_back(std::move(missing));
        report.notes.push_back("Trust Posture was not recorded by this watch; Sensor Epoch facts derived from archived coverage remain available");
    } else {
        TrustFact recorded;
        recorded.id = "trust_posture_recorded";
        recorded.state = TrustFactState::Observed;
        recorded.value = "true";
        recorded.source = "trust-posture observation";
        report.facts.insert(report.facts.begin(), std::move(recorded));
    }

    std::sort(report.sensorEpochs.begin(), report.sensorEpochs.end(), [](const auto& left, const auto& right) {
        if (left.sequence != right.sequence) return left.sequence < right.sequence;
        return left.id < right.id;
    });
    std::sort(report.facts.begin(), report.facts.end(), [](const auto& left, const auto& right) {
        return left.id < right.id;
    });
    report.valid = report.errors.empty();
    return report;
}

} // namespace rescue
