#include "rescue/coverage.hpp"

#include "rescue/observation.hpp"
#include "rescue/util.hpp"

#include <algorithm>
#include <charconv>
#include <cctype>
#include <filesystem>
#include <iomanip>
#include <limits>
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

struct ReplayArchive {
    ArchiveVerificationResult verification;
    std::vector<fs::path> segments;
    std::string fingerprint;
};

bool hasCanonicalSegmentName(const fs::path& path, std::uint64_t& index) {
    const std::string name = path.filename().string();
    constexpr std::size_t prefixBytes = 7U;
    constexpr std::size_t digits = 6U;
    constexpr std::size_t suffixBytes = 9U;
    if (name.size() != prefixBytes + digits + suffixBytes ||
        name.rfind("events-", 0U) != 0U ||
        name.compare(prefixBytes + digits, suffixBytes, ".jsonl.gz") != 0) return false;
    index = 0U;
    for (std::size_t offset = prefixBytes; offset < prefixBytes + digits; ++offset) {
        const char character = name[offset];
        if (character < '0' || character > '9') return false;
        index = index * 10U + static_cast<std::uint64_t>(character - '0');
    }
    std::ostringstream expected;
    expected << "events-" << std::setw(6) << std::setfill('0') << index << ".jsonl.gz";
    return expected.str() == name;
}

std::vector<fs::path> eventSegments(const std::string& directory,
                                    std::size_t maximumSegments,
                                    std::string& error) {
    std::vector<std::pair<std::uint64_t, fs::path>> indexed;
    std::error_code filesystemError;
    if (!fs::is_directory(directory, filesystemError) || filesystemError) {
        error = "coverage input is not a readable archive directory";
        return {};
    }
    for (fs::directory_iterator iterator(directory,
                                         fs::directory_options::skip_permission_denied,
                                         filesystemError), end;
         iterator != end && !filesystemError; iterator.increment(filesystemError)) {
        std::uint64_t index = 0U;
        if (!hasCanonicalSegmentName(iterator->path(), index)) continue;
        std::error_code statusError;
        const fs::file_status status = iterator->symlink_status(statusError);
        if (statusError || fs::is_symlink(status) || !fs::is_regular_file(status)) {
            error = "coverage archive segment is not a regular no-follow file: " +
                    iterator->path().string();
            return {};
        }
        if (indexed.size() >= maximumSegments) {
            error = "coverage archive exceeds the configured segment bound";
            return {};
        }
        indexed.emplace_back(index, iterator->path());
    }
    if (filesystemError) {
        error = "could not enumerate coverage archive: " + filesystemError.message();
        return {};
    }
    std::sort(indexed.begin(), indexed.end(), [](const auto& left, const auto& right) {
        return left.first < right.first;
    });
    std::vector<fs::path> result;
    result.reserve(indexed.size());
    for (std::size_t position = 0U; position < indexed.size(); ++position) {
        if (indexed[position].first != static_cast<std::uint64_t>(position)) {
            error = "coverage archive segment indexes are not canonical and contiguous";
            return {};
        }
        result.push_back(indexed[position].second);
    }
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
            error = "coverage archive observation exceeds the configured line bound";
            return false;
        }
    }
}

std::optional<std::string> archiveFingerprint(const std::string& directory,
                                              const std::vector<fs::path>& segments,
                                              std::string& error) {
    std::ostringstream material;
    const auto addFile = [&](const fs::path& path) -> bool {
        std::error_code sizeError;
        const std::uintmax_t size = fs::file_size(path, sizeError);
        if (sizeError) {
            error = "could not size archive member for coverage replay: " + path.string();
            return false;
        }
        const std::string digest = sha256File(path.string());
        if (digest == "unreadable" || digest == "hash-error") {
            error = "could not hash archive member for coverage replay: " + path.string();
            return false;
        }
        material << path.filename().string() << '\0' << size << '\0' << digest << '\n';
        return true;
    };
    if (!addFile(fs::path(directory) / "session.json")) return std::nullopt;
    for (const auto& segment : segments) {
        if (!addFile(segment)) return std::nullopt;
    }

    const std::string bytes = material.str();
    unsigned char digest[EVP_MAX_MD_SIZE]{};
    unsigned int length = 0U;
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (!context) {
        error = "could not allocate coverage replay fingerprint context";
        return std::nullopt;
    }
    const bool ok = EVP_DigestInit_ex(context, EVP_sha256(), nullptr) == 1 &&
                    EVP_DigestUpdate(context, bytes.data(), bytes.size()) == 1 &&
                    EVP_DigestFinal_ex(context, digest, &length) == 1;
    EVP_MD_CTX_free(context);
    if (!ok) {
        error = "could not compute coverage replay fingerprint";
        return std::nullopt;
    }
    std::ostringstream output;
    output << std::hex << std::setfill('0');
    for (unsigned int offset = 0U; offset < length; ++offset) {
        output << std::setw(2) << static_cast<unsigned int>(digest[offset]);
    }
    return output.str();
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

bool prepareReplay(const std::string& archiveDirectory, const CoverageLimits& limits,
                   ReplayArchive& replay, std::vector<std::string>& errors) {
    replay.verification = verifyObservationArchive(archiveDirectory);
    if (!replay.verification.valid) {
        errors.push_back("finalized archive verification failed");
        errors.insert(errors.end(), replay.verification.errors.begin(),
                      replay.verification.errors.end());
        return false;
    }
    if (replay.verification.segments > limits.maximumArchiveSegments) {
        errors.push_back("archive exceeds the coverage segment bound");
        return false;
    }
    if (replay.verification.records > limits.maximumArchiveRecords) {
        errors.push_back("archive exceeds the coverage record bound");
        return false;
    }
    std::string enumerationError;
    replay.segments = eventSegments(archiveDirectory, limits.maximumArchiveSegments,
                                    enumerationError);
    if (!enumerationError.empty()) {
        errors.push_back(enumerationError);
        return false;
    }
    if (replay.segments.size() != replay.verification.segments) {
        errors.push_back("archive segment membership changed after verification");
        return false;
    }
    std::string fingerprintError;
    const auto fingerprint = archiveFingerprint(archiveDirectory, replay.segments,
                                                fingerprintError);
    if (!fingerprint) {
        errors.push_back(fingerprintError);
        return false;
    }
    replay.fingerprint = *fingerprint;
    return true;
}

template <typename Callback>
bool replayObservations(const std::string& archiveDirectory,
                        const CoverageLimits& limits,
                        const ReplayArchive& replay,
                        Callback&& callback,
                        std::uint64_t& recordsScanned,
                        std::vector<std::string>& errors) {
    std::uint64_t expectedSequence = replay.verification.firstSequence;
    recordsScanned = 0U;
    for (const auto& path : replay.segments) {
        gzFile stream = ::gzopen(path.c_str(), "rb");
        if (!stream) {
            errors.push_back("could not open coverage archive segment: " + path.string());
            return false;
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
                errors.push_back("invalid observation during coverage replay: " + parsed.error);
                return false;
            }
            if (parsed.observation->sequence != expectedSequence) {
                (void)::gzclose(stream);
                errors.push_back("archive changed or lost sequence continuity during coverage replay");
                return false;
            }
            ++expectedSequence;
            ++recordsScanned;
            callback(*parsed.observation);
        }
        const int closeResult = ::gzclose(stream);
        if (!readError.empty()) {
            errors.push_back("coverage replay stopped: " + readError);
            return false;
        }
        if (closeResult != Z_OK) {
            errors.push_back("coverage archive gzip segment did not close cleanly");
            return false;
        }
        if (firstLine) {
            errors.push_back("coverage archive segment is empty");
            return false;
        }
    }
    if (recordsScanned != replay.verification.records ||
        (replay.verification.records > 0U &&
         expectedSequence != replay.verification.lastSequence + 1U)) {
        errors.push_back("coverage replay count does not match verified archive metadata");
        return false;
    }
    const ArchiveVerificationResult post = verifyObservationArchive(archiveDirectory);
    if (!archiveSummariesMatch(replay.verification, post)) {
        errors.push_back("archive changed during coverage replay");
        errors.insert(errors.end(), post.errors.begin(), post.errors.end());
        return false;
    }
    std::string fingerprintError;
    const auto finalFingerprint = archiveFingerprint(archiveDirectory, replay.segments,
                                                     fingerprintError);
    if (!finalFingerprint || *finalFingerprint != replay.fingerprint) {
        errors.push_back(finalFingerprint ? "archive bytes changed during coverage replay"
                                          : fingerprintError);
        return false;
    }
    return true;
}

std::optional<std::string> attribute(const Observation& observation,
                                     const std::string& name) {
    const auto found = observation.attributes.find(name);
    if (found == observation.attributes.end()) return std::nullopt;
    return found->second;
}

bool parseUnsigned(const std::string& text, std::uint64_t& value) {
    if (text.empty()) return false;
    const char* begin = text.data();
    const char* end = begin + text.size();
    std::uint64_t parsed = 0U;
    const auto conversion = std::from_chars(begin, end, parsed, 10);
    if (conversion.ec != std::errc{} || conversion.ptr != end) return false;
    value = parsed;
    return true;
}

bool parseInt(const std::string& text, int& value) {
    if (text.empty()) return false;
    const char* begin = text.data();
    const char* end = begin + text.size();
    int parsed = 0;
    const auto conversion = std::from_chars(begin, end, parsed, 10);
    if (conversion.ec != std::errc{} || conversion.ptr != end) return false;
    value = parsed;
    return true;
}

bool parseBooleanValue(const std::string& text, bool& value) {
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

int coverageSeverityRank(CoverageState state) {
    switch (state) {
        case CoverageState::Lost: return 5;
        case CoverageState::Unavailable: return 4;
        case CoverageState::Degraded: return 3;
        case CoverageState::Indeterminate: return 2;
        case CoverageState::Reconciled: return 1;
        case CoverageState::Complete: return 0;
    }
    return 2;
}

struct ChallengeCoverageOverlay {
    std::string domain;
    std::uint64_t firstSequence{0U};
    std::uint64_t lastSequence{0U};
    CoverageState state{CoverageState::Indeterminate};
    std::string reason;
};

struct PendingChallenge {
    std::uint64_t issuedSequence{0U};
    std::string templateName;
    bool manual{false};
};

std::pair<std::uint64_t, std::uint64_t> medianAndMad(std::vector<std::uint64_t> values) {
    if (values.empty()) return {0U, 0U};
    const auto median = [](std::vector<std::uint64_t> sample) {
        std::sort(sample.begin(), sample.end());
        const std::size_t middle = sample.size() / 2U;
        if (sample.size() % 2U != 0U) return sample[middle];
        const std::uint64_t low = sample[middle - 1U];
        const std::uint64_t high = sample[middle];
        return low + (high - low) / 2U;
    };
    const std::uint64_t center = median(values);
    std::vector<std::uint64_t> deviations;
    deviations.reserve(values.size());
    for (const std::uint64_t value : values) {
        deviations.push_back(value >= center ? value - center : center - value);
    }
    return {center, median(std::move(deviations))};
}


CoverageLatencyCalibration robustLatencyCalibration(const std::vector<std::uint64_t>& samples) {
    CoverageLatencyCalibration result;
    result.samples = samples.size();
    if (samples.empty()) return result;
    const auto [median, mad] = medianAndMad(samples);
    result.latencyAvailable = true;
    result.medianMilliseconds = median;
    result.madMilliseconds = mad;
    constexpr std::size_t kMinimumGraceSamples = 3U;
    constexpr std::uint64_t kMinimumGraceMarginMs = 250U;
    constexpr std::uint64_t kMaximumGraceMs = 60000U;
    if (samples.size() < kMinimumGraceSamples) return result;

    const std::uint64_t scaledMad = mad > kMaximumGraceMs / 4U
        ? kMaximumGraceMs : mad * 4U;
    const std::uint64_t margin = std::max(kMinimumGraceMarginMs, scaledMad);
    const std::uint64_t uncapped = median > kMaximumGraceMs - std::min(margin, kMaximumGraceMs)
        ? kMaximumGraceMs : median + margin;
    result.graceAvailable = true;
    result.graceMilliseconds = std::min(kMaximumGraceMs, uncapped);
    return result;
}

void applyCoverageOverlay(std::vector<CoverageInterval>& intervals,
                          const ChallengeCoverageOverlay& overlay) {
    if (overlay.firstSequence == 0U || overlay.lastSequence < overlay.firstSequence) return;
    std::vector<CoverageInterval> updated;
    updated.reserve(intervals.size() + 4U);
    for (const auto& interval : intervals) {
        if (interval.domain != overlay.domain || interval.lastSequence < overlay.firstSequence ||
            interval.firstSequence > overlay.lastSequence) {
            updated.push_back(interval);
            continue;
        }
        const std::uint64_t overlapFirst = std::max(interval.firstSequence, overlay.firstSequence);
        const std::uint64_t overlapLast = std::min(interval.lastSequence, overlay.lastSequence);
        if (interval.firstSequence < overlapFirst) {
            updated.push_back({interval.domain, interval.state, interval.firstSequence,
                               overlapFirst - 1U, interval.reason});
        }
        CoverageState state = interval.state;
        std::string reason = interval.reason;
        const int existingRank = coverageSeverityRank(interval.state);
        const int overlayRank = coverageSeverityRank(overlay.state);
        if (overlayRank > existingRank) {
            state = overlay.state;
            reason = overlay.reason;
        } else if (overlayRank == existingRank && reason.find(overlay.reason) == std::string::npos) {
            reason += "; " + overlay.reason;
        }
        updated.push_back({interval.domain, state, overlapFirst, overlapLast, reason});
        if (overlapLast < interval.lastSequence) {
            updated.push_back({interval.domain, interval.state, overlapLast + 1U,
                               interval.lastSequence, interval.reason});
        }
    }
    intervals = std::move(updated);
}

void mergeCoverageIntervals(std::vector<CoverageInterval>& intervals) {
    std::stable_sort(intervals.begin(), intervals.end(),
                     [](const CoverageInterval& left, const CoverageInterval& right) {
                         if (left.domain != right.domain) return left.domain < right.domain;
                         return left.firstSequence < right.firstSequence;
                     });
    std::vector<CoverageInterval> merged;
    merged.reserve(intervals.size());
    for (const auto& interval : intervals) {
        if (!merged.empty() && merged.back().domain == interval.domain &&
            merged.back().state == interval.state && merged.back().reason == interval.reason &&
            merged.back().lastSequence + 1U == interval.firstSequence) {
            merged.back().lastSequence = interval.lastSequence;
        } else {
            merged.push_back(interval);
        }
    }
    intervals = std::move(merged);
}

class DomainTracker {
public:
    DomainTracker(std::string domain, std::uint64_t firstSequence)
        : domain_(std::move(domain)), currentStart_(firstSequence) {}

    void setBase(std::uint64_t sequence, CoverageState state, const std::string& reason) {
        baseState_ = state;
        baseReason_ = reason;
        transitionToEffective(sequence);
    }

    void setOverlay(const std::string& key, std::uint64_t sequence,
                    CoverageState state, const std::string& reason) {
        overlays_[key] = {state, reason};
        transitionToEffective(sequence);
    }

    void clearOverlay(const std::string& key, std::uint64_t sequence) {
        overlays_.erase(key);
        transitionToEffective(sequence);
    }

    void finish(std::uint64_t lastSequence, std::vector<CoverageInterval>& output) {
        if (currentStart_ == 0U || lastSequence < currentStart_) return;
        output.push_back({domain_, currentState_, currentStart_, lastSequence, currentReason_});
    }

    void appendClosed(std::vector<CoverageInterval>& output) {
        output.insert(output.end(), intervals_.begin(), intervals_.end());
        intervals_.clear();
    }

private:
    struct Overlay {
        CoverageState state{CoverageState::Indeterminate};
        std::string reason;
    };

    std::pair<CoverageState, std::string> effective() const {
        CoverageState state = baseState_;
        std::string reason = baseReason_;
        int rank = coverageSeverityRank(state);
        for (const auto& [key, overlay] : overlays_) {
            (void)key;
            const int overlayRank = coverageSeverityRank(overlay.state);
            if (overlayRank > rank) {
                state = overlay.state;
                reason = overlay.reason;
                rank = overlayRank;
            } else if (overlayRank == rank && overlay.state == state &&
                       reason.find(overlay.reason) == std::string::npos) {
                reason += "; " + overlay.reason;
            }
        }
        return {state, reason};
    }

    void transitionToEffective(std::uint64_t sequence) {
        const auto [state, reason] = effective();
        transition(sequence, state, reason);
    }

    void transition(std::uint64_t sequence, CoverageState state, const std::string& reason) {
        if (sequence < currentStart_) return;
        if (state == currentState_ && reason == currentReason_) return;
        if (sequence == currentStart_) {
            currentState_ = state;
            currentReason_ = reason;
            return;
        }
        intervals_.push_back({domain_, currentState_, currentStart_, sequence - 1U,
                              currentReason_});
        currentStart_ = sequence;
        currentState_ = state;
        currentReason_ = reason;
    }

    std::string domain_;
    CoverageState baseState_{CoverageState::Indeterminate};
    std::string baseReason_{"no coverage state was recorded yet"};
    std::map<std::string, Overlay> overlays_;
    std::uint64_t currentStart_{0U};
    CoverageState currentState_{CoverageState::Indeterminate};
    std::string currentReason_{"no coverage state was recorded yet"};
    std::vector<CoverageInterval> intervals_;
};

CoverageState processBaseState(const std::string& mode) {
    if (mode == "CN_PROC") return CoverageState::Reconciled;
    if (mode == "POLLING" || mode == "POLLING FALLBACK") return CoverageState::Degraded;
    return CoverageState::Unavailable;
}

CoverageState networkBaseState(const std::string& mode) {
    if (mode == "CONNTRACK") return CoverageState::Reconciled;
    if (mode == "PROC-NET-DELTA" || mode == "SNAPSHOT" || mode == "SNAPSHOT FALLBACK") {
        return CoverageState::Degraded;
    }
    return CoverageState::Unavailable;
}

void applyCoverageObservation(const Observation& observation,
                              DomainTracker& process,
                              DomainTracker& network,
                              DomainTracker& filesystem,
                              DomainTracker& sensorGraph,
                              DomainTracker& sensorDirect) {
    if (const auto mode = attribute(observation, "process_event_mode")) {
        process.setBase(observation.sequence, processBaseState(*mode),
                        "process telemetry mode " + *mode +
                        "; /proc reconciliation recorded");
    } else if (observation.source == "collector" &&
               observation.message.find("Event-driven process execution and exit telemetry is active") !=
                   std::string::npos) {
        process.setBase(observation.sequence, CoverageState::Reconciled,
                        "CN_PROC event telemetry active with /proc reconciliation");
    } else if (observation.source == "collector" &&
               (observation.message.find("Kernel process connector is unavailable") != std::string::npos ||
                observation.message.find("Event-driven process telemetry unavailable") != std::string::npos)) {
        process.setBase(observation.sequence, CoverageState::Degraded,
                        "process events unavailable; periodic /proc snapshots remain");
    }

    if (const auto mode = attribute(observation, "network_event_mode")) {
        network.setBase(observation.sequence, networkBaseState(*mode),
                        "network telemetry mode " + *mode +
                        "; socket-state reconciliation recorded");
    } else if (observation.source == "collector" &&
               observation.message.find("Kernel conntrack connection events are active") !=
                   std::string::npos) {
        network.setBase(observation.sequence, CoverageState::Reconciled,
                        "kernel conntrack active with proc-net reconciliation");
    } else if (observation.source == "collector" &&
               (observation.message.find("Kernel network events are unavailable") != std::string::npos ||
                observation.message.find("Network event telemetry unavailable") != std::string::npos)) {
        network.setBase(observation.sequence, CoverageState::Degraded,
                        "kernel network events unavailable; snapshot/delta fallback remains");
    }

    if (observation.source == "sensor-principal") {
        const auto graphCompleteValue = attribute(observation, "pipewire_graph_complete");
        const auto graphAvailableValue = attribute(observation, "pipewire_backend_available");
        bool graphComplete = false;
        bool graphAvailable = false;
        const bool haveGraphComplete = graphCompleteValue &&
            parseBooleanValue(*graphCompleteValue, graphComplete);
        const bool haveGraphAvailable = graphAvailableValue &&
            parseBooleanValue(*graphAvailableValue, graphAvailable);
        if (haveGraphComplete || haveGraphAvailable) {
            if (haveGraphComplete && graphComplete) {
                sensorGraph.setBase(observation.sequence, CoverageState::Reconciled,
                                    "native PipeWire registry/node/link graph snapshot completed");
            } else if (haveGraphAvailable && !graphAvailable) {
                sensorGraph.setBase(observation.sequence, CoverageState::Unavailable,
                                    "local PipeWire graph backend unavailable or inaccessible");
            } else {
                sensorGraph.setBase(observation.sequence, CoverageState::Degraded,
                                    "PipeWire graph observer available but snapshot incomplete/timed out/bounded");
            }
        }

        const auto directCompleteValue =
            attribute(observation, "direct_device_handle_coverage_complete");
        bool directComplete = false;
        if (directCompleteValue && parseBooleanValue(*directCompleteValue, directComplete)) {
            sensorDirect.setBase(observation.sequence,
                                 directComplete ? CoverageState::Reconciled
                                                : CoverageState::Degraded,
                                 directComplete
                                     ? "bounded /proc fd enumeration completed for direct ALSA/V4L2 handle context"
                                     : "direct ALSA/V4L2 handle enumeration was partial, unreadable, or bounded");
        }
    }

    if (observation.source == "filesystem") {
        const auto availableValue = attribute(observation, "available");
        const auto truncatedValue = attribute(observation, "truncated");
        bool available = false;
        bool truncated = false;
        if (availableValue && parseBooleanValue(*availableValue, available)) {
            if (!available) {
                filesystem.setBase(observation.sequence, CoverageState::Unavailable,
                                   "inotify filesystem watcher is unavailable");
            } else if (truncatedValue && parseBooleanValue(*truncatedValue, truncated) && truncated) {
                filesystem.setBase(observation.sequence, CoverageState::Degraded,
                                   "inotify watcher is active but configured watch coverage is truncated");
            } else {
                filesystem.setBase(observation.sequence, CoverageState::Reconciled,
                                   "inotify watcher is active for configured roots including /dev/shm");
            }
        }
        if (observation.message.find("Inotify queue overflowed") != std::string::npos) {
            filesystem.setOverlay("inotify-overflow", observation.sequence, CoverageState::Lost,
                                  "inotify queue overflow recorded; filesystem event continuity was lost");
        }
        if (observation.message.find("Rebuilt persistence watch tree") != std::string::npos) {
            filesystem.clearOverlay("inotify-overflow", observation.sequence);
        }
    }

    const auto findingKey = attribute(observation, "finding_key");
    const auto findingState = attribute(observation, "finding_state");
    if (findingKey && findingState) {
        if (*findingKey == "collector-health") {
            if (*findingState == "active") {
                process.setOverlay("collector-health", observation.sequence, CoverageState::Degraded,
                                   "privileged collector unavailable");
                network.setOverlay("collector-health", observation.sequence, CoverageState::Degraded,
                                   "privileged collector unavailable");
            } else if (*findingState == "resolved") {
                process.clearOverlay("collector-health", observation.sequence);
                network.clearOverlay("collector-health", observation.sequence);
            }
        } else if (*findingKey == "process-event-loss" ||
                   *findingKey == "process-reconciliation") {
            if (*findingState == "active") {
                process.setOverlay(*findingKey, observation.sequence, CoverageState::Degraded,
                                   *findingKey == "process-event-loss"
                                       ? "process-event continuity loss was recorded"
                                       : "process event/live-state reconciliation contradiction was active");
            } else if (*findingState == "resolved") {
                process.clearOverlay(*findingKey, observation.sequence);
            }
        } else if (*findingKey == "network-event-loss") {
            if (*findingState == "active") {
                network.setOverlay("network-event-loss", observation.sequence, CoverageState::Lost,
                                   "network-event continuity loss was recorded");
            } else if (*findingState == "resolved") {
                network.clearOverlay("network-event-loss", observation.sequence);
            }
        } else if (*findingKey == "persistence-watch-truncated") {
            if (*findingState == "active") {
                filesystem.setOverlay("persistence-watch-truncated", observation.sequence,
                                      CoverageState::Degraded,
                                      "configured inotify watch coverage is truncated");
            } else if (*findingState == "resolved") {
                filesystem.clearOverlay("persistence-watch-truncated", observation.sequence);
            }
        }
    }
}

bool stateSupportsNegativeClaim(CoverageState state) {
    return state == CoverageState::Complete || state == CoverageState::Reconciled;
}

std::vector<CoverageInterval> intervalsForDomain(const CoverageLedger& ledger,
                                                 const std::string& domain) {
    std::vector<CoverageInterval> result;
    for (const auto& interval : ledger.intervals) {
        if (interval.domain == domain) result.push_back(interval);
    }
    return result;
}

bool rangeCovered(const CoverageLedger& ledger, const std::string& domain,
                  std::uint64_t first, std::uint64_t last,
                  std::vector<std::string>& blockers) {
    const auto intervals = intervalsForDomain(ledger, domain);
    std::uint64_t cursor = first;
    for (const auto& interval : intervals) {
        if (interval.lastSequence < first || interval.firstSequence > last) continue;
        const std::uint64_t overlapFirst = std::max(first, interval.firstSequence);
        const std::uint64_t overlapLast = std::min(last, interval.lastSequence);
        if (overlapFirst > cursor) {
            blockers.push_back(domain + " has an unclassified gap at sequences " +
                               std::to_string(cursor) + "-" +
                               std::to_string(overlapFirst - 1U));
        }
        if (!stateSupportsNegativeClaim(interval.state)) {
            blockers.push_back(domain + " coverage is " + coverageStateName(interval.state) +
                               " at sequences " + std::to_string(overlapFirst) + "-" +
                               std::to_string(overlapLast) + ": " + interval.reason);
        }
        if (overlapLast == std::numeric_limits<std::uint64_t>::max()) {
            cursor = overlapLast;
            break;
        }
        cursor = std::max(cursor, overlapLast + 1U);
        if (cursor > last) break;
    }
    if (cursor <= last) {
        blockers.push_back(domain + " has no sufficient coverage through sequences " +
                           std::to_string(cursor) + "-" + std::to_string(last));
    }
    return blockers.empty();
}

bool observationMatchesIdentity(const Observation& observation, int pid,
                                std::uint64_t startTimeTicks) {
    if (!observation.pid || *observation.pid != pid) return false;
    const auto ticks = attribute(observation, "start_time_ticks");
    if (!ticks) return false;
    std::uint64_t parsed = 0U;
    return parseUnsigned(*ticks, parsed) && parsed == startTimeTicks;
}


bool isCoverageChallengeTelemetry(const Observation& observation) {
    const auto tagged = attribute(observation, "coverage_challenge_telemetry");
    return tagged && *tagged == "true";
}

} // namespace

const char* coverageStateName(CoverageState state) {
    switch (state) {
        case CoverageState::Complete: return "complete";
        case CoverageState::Reconciled: return "reconciled";
        case CoverageState::Degraded: return "degraded";
        case CoverageState::Lost: return "lost";
        case CoverageState::Unavailable: return "unavailable";
        case CoverageState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* claimDependencyStateName(ClaimDependencyState state) {
    switch (state) {
        case ClaimDependencyState::Satisfied: return "satisfied";
        case ClaimDependencyState::Blocked: return "blocked";
        case ClaimDependencyState::Contradicted: return "contradicted";
    }
    return "blocked";
}

const char* provableAnswerStatusName(ProvableAnswerStatus status) {
    switch (status) {
        case ProvableAnswerStatus::ProvenWithinCoverage: return "PROVEN-WITHIN-COVERAGE";
        case ProvableAnswerStatus::Disproven: return "DISPROVEN";
        case ProvableAnswerStatus::Indeterminate: return "INDETERMINATE";
    }
    return "INDETERMINATE";
}

CoverageLedger buildCoverageLedger(const std::string& archiveDirectory,
                                   const CoverageLimits& limits) {
    CoverageLedger ledger;
    ReplayArchive replay;
    if (!prepareReplay(archiveDirectory, limits, replay, ledger.errors)) {
        ledger.archive = replay.verification;
        return ledger;
    }
    ledger.archive = replay.verification;
    if (ledger.archive.records == 0U) {
        ledger.errors.push_back("coverage ledger requires at least one archived observation");
        return ledger;
    }

    DomainTracker process("process-identity", ledger.archive.firstSequence);
    DomainTracker network("network", ledger.archive.firstSequence);
    DomainTracker filesystem("filesystem-watch", ledger.archive.firstSequence);
    DomainTracker sensorGraph("sensor-media-graph", ledger.archive.firstSequence);
    DomainTracker sensorDirect("sensor-direct-device", ledger.archive.firstSequence);
    std::map<std::string, PendingChallenge> pendingChallenges;
    std::vector<ChallengeCoverageOverlay> challengeOverlays;
    std::vector<std::uint64_t> processLatencies;
    std::vector<std::uint64_t> networkLatencies;
    std::vector<std::uint64_t> filesystemLatencies;
    std::size_t challengeSourceRecords = 0U;
    bool challengeRecordBoundExceeded = false;

    const auto addChallengeOverlay = [&](const std::string& templateName,
                                         std::uint64_t firstSequence,
                                         std::uint64_t lastSequence,
                                         CoverageState state,
                                         const std::string& reason) {
        if (firstSequence == 0U) firstSequence = ledger.archive.firstSequence;
        if (lastSequence < firstSequence) lastSequence = firstSequence;
        if (templateName == "process-loopback-udp-v1") {
            challengeOverlays.push_back({"process-identity", firstSequence, lastSequence,
                                         state, reason});
            challengeOverlays.push_back({"network", firstSequence, lastSequence,
                                         state, reason});
        } else if (templateName == "tmpfs-file-lifecycle-v1") {
            challengeOverlays.push_back({"filesystem-watch", firstSequence, lastSequence,
                                         state, reason});
        } else {
            challengeOverlays.push_back({"process-identity", firstSequence, lastSequence,
                                         state, reason});
            challengeOverlays.push_back({"network", firstSequence, lastSequence,
                                         state, reason});
            challengeOverlays.push_back({"filesystem-watch", firstSequence, lastSequence,
                                         state, reason});
        }
    };

    std::uint64_t records = 0U;
    if (!replayObservations(archiveDirectory, limits, replay,
            [&](const Observation& observation) {
                applyCoverageObservation(observation, process, network, filesystem,
                                         sensorGraph, sensorDirect);
                if (observation.source != "coverage-challenge") return;
                ++challengeSourceRecords;
                if (challengeSourceRecords > limits.maximumChallengeRecords) {
                    challengeRecordBoundExceeded = true;
                    return;
                }

                const auto phase = attribute(observation, "challenge_phase");
                if (!phase || (*phase != "issued" && *phase != "result")) return;

                const auto id = attribute(observation, "challenge_id");
                const auto templateName = attribute(observation, "challenge_template");
                if (!id || id->empty() || !templateName || templateName->empty()) {
                    addChallengeOverlay("", observation.sequence, observation.sequence,
                                        CoverageState::Indeterminate,
                                        "malformed Active Coverage Challenge record prevents trustworthy calibration");
                    ledger.notes.push_back(
                        "A malformed Active Coverage Challenge record at sequence " +
                        std::to_string(observation.sequence) +
                        " was treated conservatively as indeterminate sensor trust.");
                    return;
                }

                if (*phase == "issued") {
                    bool manual = false;
                    const auto manualValue = attribute(observation, "manual");
                    if (!manualValue || !parseBooleanValue(*manualValue, manual)) {
                        addChallengeOverlay(*templateName, observation.sequence, observation.sequence,
                                            CoverageState::Indeterminate,
                                            "malformed Active Coverage Challenge issuance metadata");
                        ledger.notes.push_back(
                            "Challenge " + *id + " has malformed issuance metadata.");
                        return;
                    }
                    if (pendingChallenges.find(*id) != pendingChallenges.end()) {
                        addChallengeOverlay(*templateName,
                                            pendingChallenges[*id].issuedSequence,
                                            observation.sequence,
                                            CoverageState::Indeterminate,
                                            "duplicate Active Coverage Challenge identifier");
                        ledger.notes.push_back(
                            "Duplicate challenge identifier " + *id +
                            " prevents unambiguous calibration linkage.");
                        return;
                    }
                    pendingChallenges.emplace(*id, PendingChallenge{
                        observation.sequence, *templateName, manual});
                    ++ledger.challengeCalibration.issued;
                    return;
                }

                CoverageChallengeRecord challenge;
                challenge.challengeId = *id;
                challenge.templateName = *templateName;
                challenge.resultSequence = observation.sequence;

                const auto status = attribute(observation, "challenge_status");
                const auto issuedSequence = attribute(observation, "challenge_issued_sequence");
                const auto manualValue = attribute(observation, "manual");
                const auto deadlineValue = attribute(observation, "deadline_reached");
                const auto abortedValue = attribute(observation, "aborted");
                const auto processGeneratedValue = attribute(observation, "process_generated");
                const auto networkGeneratedValue = attribute(observation, "network_generated");
                const auto processObservedValue = attribute(observation, "process_observed");
                const auto networkObservedValue = attribute(observation, "network_observed");
                const auto processLatencyValue = attribute(observation, "process_latency_ms");
                const auto networkLatencyValue = attribute(observation, "network_latency_ms");
                const auto filesystemGeneratedValue = attribute(observation, "filesystem_generated");
                const auto filesystemObservedValue = attribute(observation, "filesystem_observed");
                const auto filesystemCreateValue = attribute(observation, "filesystem_create_observed");
                const auto filesystemWriteValue = attribute(observation, "filesystem_write_observed");
                const auto filesystemRenameValue = attribute(observation, "filesystem_rename_observed");
                const auto filesystemRemoveValue = attribute(observation, "filesystem_remove_observed");
                const auto filesystemLatencyValue = attribute(observation, "filesystem_latency_ms");
                const auto cleanup = attribute(observation, "cleanup_result");

                std::uint64_t parsedIssued = 0U;
                bool manual = false;
                bool deadlineReached = false;
                bool aborted = false;
                bool processGenerated = false;
                bool networkGenerated = false;
                bool processObserved = false;
                bool networkObserved = false;
                bool filesystemGenerated = false;
                bool filesystemObserved = false;
                bool filesystemCreateObserved = false;
                bool filesystemWriteObserved = false;
                bool filesystemRenameObserved = false;
                bool filesystemRemoveObserved = false;
                std::uint64_t processLatency = 0U;
                std::uint64_t networkLatency = 0U;
                std::uint64_t filesystemLatency = 0U;

                bool filesystemMetadataValid = true;
                const bool filesystemTemplate = *templateName == "tmpfs-file-lifecycle-v1";
                if (filesystemGeneratedValue) {
                    filesystemMetadataValid = parseBooleanValue(*filesystemGeneratedValue,
                                                                 filesystemGenerated);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }
                if (filesystemObservedValue) {
                    filesystemMetadataValid = filesystemMetadataValid &&
                        parseBooleanValue(*filesystemObservedValue, filesystemObserved);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }
                if (filesystemCreateValue) {
                    filesystemMetadataValid = filesystemMetadataValid &&
                        parseBooleanValue(*filesystemCreateValue, filesystemCreateObserved);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }
                if (filesystemWriteValue) {
                    filesystemMetadataValid = filesystemMetadataValid &&
                        parseBooleanValue(*filesystemWriteValue, filesystemWriteObserved);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }
                if (filesystemRenameValue) {
                    filesystemMetadataValid = filesystemMetadataValid &&
                        parseBooleanValue(*filesystemRenameValue, filesystemRenameObserved);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }
                if (filesystemRemoveValue) {
                    filesystemMetadataValid = filesystemMetadataValid &&
                        parseBooleanValue(*filesystemRemoveValue, filesystemRemoveObserved);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }
                if (filesystemLatencyValue) {
                    filesystemMetadataValid = filesystemMetadataValid &&
                        parseUnsigned(*filesystemLatencyValue, filesystemLatency);
                } else if (filesystemTemplate) {
                    filesystemMetadataValid = false;
                }

                const bool metadataValid = status && !status->empty() && issuedSequence &&
                    parseUnsigned(*issuedSequence, parsedIssued) && manualValue &&
                    parseBooleanValue(*manualValue, manual) && deadlineValue &&
                    parseBooleanValue(*deadlineValue, deadlineReached) && abortedValue &&
                    parseBooleanValue(*abortedValue, aborted) && processGeneratedValue &&
                    parseBooleanValue(*processGeneratedValue, processGenerated) &&
                    networkGeneratedValue &&
                    parseBooleanValue(*networkGeneratedValue, networkGenerated) &&
                    processObservedValue &&
                    parseBooleanValue(*processObservedValue, processObserved) &&
                    networkObservedValue &&
                    parseBooleanValue(*networkObservedValue, networkObserved) &&
                    processLatencyValue && parseUnsigned(*processLatencyValue, processLatency) &&
                    networkLatencyValue && parseUnsigned(*networkLatencyValue, networkLatency) &&
                    filesystemMetadataValid && cleanup && !cleanup->empty();

                const auto pending = pendingChallenges.find(*id);
                const bool linked = metadataValid && pending != pendingChallenges.end() &&
                    pending->second.issuedSequence == parsedIssued &&
                    pending->second.templateName == *templateName &&
                    pending->second.manual == manual && parsedIssued < observation.sequence;
                if (!linked) {
                    const std::uint64_t first = pending != pendingChallenges.end()
                        ? pending->second.issuedSequence
                        : (parsedIssued > 0U ? parsedIssued : observation.sequence);
                    addChallengeOverlay(*templateName, first, observation.sequence,
                                        CoverageState::Indeterminate,
                                        "unlinked or malformed Active Coverage Challenge result");
                    ledger.notes.push_back(
                        "Challenge result " + *id + " at sequence " +
                        std::to_string(observation.sequence) +
                        " could not be linked to one valid issuance; sensor trust is indeterminate for the affected interval.");
                    if (pending != pendingChallenges.end()) pendingChallenges.erase(pending);
                    return;
                }

                challenge.status = *status;
                challenge.issuedSequence = parsedIssued;
                challenge.manual = manual;
                challenge.deadlineReached = deadlineReached;
                challenge.processGenerated = processGenerated;
                challenge.networkGenerated = networkGenerated;
                challenge.filesystemGenerated = filesystemGenerated;
                challenge.processObserved = processObserved;
                challenge.networkObserved = networkObserved;
                challenge.filesystemObserved = filesystemObserved;
                challenge.filesystemCreateObserved = filesystemCreateObserved;
                challenge.filesystemWriteObserved = filesystemWriteObserved;
                challenge.filesystemRenameObserved = filesystemRenameObserved;
                challenge.filesystemRemoveObserved = filesystemRemoveObserved;
                challenge.processLatencyMilliseconds = processLatency;
                challenge.networkLatencyMilliseconds = networkLatency;
                challenge.filesystemLatencyMilliseconds = filesystemLatency;
                challenge.cleanupResult = *cleanup;
                ledger.challenges.push_back(challenge);
                ++ledger.challengeCalibration.completed;

                if (challenge.status == "success" ||
                    challenge.status == "success-with-cleanup-issue") {
                    ++ledger.challengeCalibration.successful;
                } else if (challenge.status == "partial") {
                    ++ledger.challengeCalibration.partial;
                } else if (challenge.status == "missed") {
                    ++ledger.challengeCalibration.missed;
                } else if (challenge.status == "generator-error") {
                    ++ledger.challengeCalibration.generatorErrors;
                } else if (challenge.status == "aborted") {
                    ++ledger.challengeCalibration.aborted;
                } else {
                    addChallengeOverlay(challenge.templateName,
                                        challenge.issuedSequence, challenge.resultSequence,
                                        CoverageState::Indeterminate,
                                        "unknown Active Coverage Challenge terminal status");
                    ledger.notes.push_back(
                        "Challenge " + challenge.challengeId +
                        " used an unknown terminal status; its affected interval is indeterminate.");
                }

                if (challenge.processObserved && challenge.processLatencyMilliseconds > 0U) {
                    processLatencies.push_back(challenge.processLatencyMilliseconds);
                }
                if (challenge.networkObserved && challenge.networkLatencyMilliseconds > 0U) {
                    networkLatencies.push_back(challenge.networkLatencyMilliseconds);
                }
                if (challenge.filesystemObserved) {
                    filesystemLatencies.push_back(challenge.filesystemLatencyMilliseconds);
                }

                if (challenge.deadlineReached && !aborted) {
                    if (challenge.processGenerated && !challenge.processObserved) {
                        challengeOverlays.push_back({
                            "process-identity", challenge.issuedSequence,
                            challenge.resultSequence, CoverageState::Degraded,
                            "known-good Active Coverage Challenge process path was generated but not observed before its deadline"});
                    }
                    if (challenge.networkGenerated && !challenge.networkObserved) {
                        challengeOverlays.push_back({
                            "network", challenge.issuedSequence,
                            challenge.resultSequence, CoverageState::Degraded,
                            "known-good Active Coverage Challenge network path was generated but not observed before its deadline"});
                    }
                    if (challenge.filesystemGenerated && !challenge.filesystemObserved) {
                        challengeOverlays.push_back({
                            "filesystem-watch", challenge.issuedSequence,
                            challenge.resultSequence, CoverageState::Degraded,
                            "known-good tmpfs file lifecycle was generated but the complete expected inotify path was not observed before its deadline"});
                    }
                }
                pendingChallenges.erase(pending);
            }, records, ledger.errors)) {
        ledger.recordsScanned = records;
        return ledger;
    }
    ledger.recordsScanned = records;
    if (challengeRecordBoundExceeded) {
        ledger.errors.push_back("Active Coverage Challenge records exceed the configured replay bound");
        return ledger;
    }

    for (const auto& [id, pending] : pendingChallenges) {
        ++ledger.challengeCalibration.unresolved;
        CoverageChallengeRecord challenge;
        challenge.challengeId = id;
        challenge.templateName = pending.templateName;
        challenge.status = "unresolved";
        challenge.issuedSequence = pending.issuedSequence;
        challenge.resultSequence = ledger.archive.lastSequence;
        challenge.manual = pending.manual;
        ledger.challenges.push_back(challenge);
        addChallengeOverlay(pending.templateName,
                            pending.issuedSequence, ledger.archive.lastSequence,
                            CoverageState::Indeterminate,
                            "Active Coverage Challenge was issued without a terminal result in the finalized archive");
    }

    const auto [processMedian, processMad] = medianAndMad(processLatencies);
    if (!processLatencies.empty()) {
        ledger.challengeCalibration.processLatencyAvailable = true;
        ledger.challengeCalibration.processMedianMilliseconds = processMedian;
        ledger.challengeCalibration.processMadMilliseconds = processMad;
    }
    const auto [networkMedian, networkMad] = medianAndMad(networkLatencies);
    if (!networkLatencies.empty()) {
        ledger.challengeCalibration.networkLatencyAvailable = true;
        ledger.challengeCalibration.networkMedianMilliseconds = networkMedian;
        ledger.challengeCalibration.networkMadMilliseconds = networkMad;
    }
    const auto [filesystemMedian, filesystemMad] = medianAndMad(filesystemLatencies);
    if (!filesystemLatencies.empty()) {
        ledger.challengeCalibration.filesystemLatencyAvailable = true;
        ledger.challengeCalibration.filesystemMedianMilliseconds = filesystemMedian;
        ledger.challengeCalibration.filesystemMadMilliseconds = filesystemMad;
    }

    ledger.intervals.push_back({"archive", CoverageState::Complete,
                                ledger.archive.firstSequence, ledger.archive.lastSequence,
                                "finalized schema-v1 archive verified with contiguous sequences, segment hashes, gzip streams, manifest metadata, and private modes"});
    process.appendClosed(ledger.intervals);
    process.finish(ledger.archive.lastSequence, ledger.intervals);
    network.appendClosed(ledger.intervals);
    network.finish(ledger.archive.lastSequence, ledger.intervals);
    filesystem.appendClosed(ledger.intervals);
    filesystem.finish(ledger.archive.lastSequence, ledger.intervals);
    sensorGraph.appendClosed(ledger.intervals);
    sensorGraph.finish(ledger.archive.lastSequence, ledger.intervals);
    sensorDirect.appendClosed(ledger.intervals);
    sensorDirect.finish(ledger.archive.lastSequence, ledger.intervals);
    for (const auto& overlay : challengeOverlays) {
        applyCoverageOverlay(ledger.intervals, overlay);
    }
    mergeCoverageIntervals(ledger.intervals);

    // Recompute robust per-template calibration only after final coverage and
    // challenge overlays exist. A successful observation made while its own
    // coverage domain is degraded/lost/unavailable must not train a wider grace.
    ledger.challengeCalibration.byTemplate.clear();
    struct HealthyTemplateWorking {
        CoverageChallengeTemplateCalibration calibration;
        std::vector<std::uint64_t> process;
        std::vector<std::uint64_t> network;
        std::vector<std::uint64_t> filesystem;
    };
    std::map<std::string, HealthyTemplateWorking> healthyTemplateWorking;
    const auto calibrationHealthy = [&](const std::string& domain,
                                        std::uint64_t first,
                                        std::uint64_t last) {
        std::vector<std::string> blockers;
        return rangeCovered(ledger, domain, first, last, blockers);
    };
    for (const auto& challenge : ledger.challenges) {
        auto& working = healthyTemplateWorking[challenge.templateName];
        working.calibration.templateName = challenge.templateName;
        ++working.calibration.issued;
        if (challenge.status == "unresolved") {
            ++working.calibration.unresolved;
            continue;
        }
        ++working.calibration.completed;
        if (challenge.status == "success" || challenge.status == "success-with-cleanup-issue") {
            ++working.calibration.successful;
        } else if (challenge.status == "partial") {
            ++working.calibration.partial;
        } else if (challenge.status == "missed") {
            ++working.calibration.missed;
        } else if (challenge.status == "generator-error") {
            ++working.calibration.generatorErrors;
        } else if (challenge.status == "aborted") {
            ++working.calibration.aborted;
        }

        const bool cleanSample = challenge.status == "success" && !challenge.deadlineReached &&
                                 challenge.cleanupResult == "clean";
        if (!cleanSample) continue;
        constexpr std::size_t kHealthySampleBound = 256U;
        if (challenge.processGenerated && challenge.processObserved &&
            challenge.processLatencyMilliseconds > 0U) {
            if (calibrationHealthy("process-identity", challenge.issuedSequence,
                                   challenge.resultSequence)) {
                if (working.process.size() < kHealthySampleBound) {
                    working.process.push_back(challenge.processLatencyMilliseconds);
                }
            } else {
                ++working.calibration.process.rejectedSamples;
            }
        }
        if (challenge.networkGenerated && challenge.networkObserved &&
            challenge.networkLatencyMilliseconds > 0U) {
            if (calibrationHealthy("network", challenge.issuedSequence,
                                   challenge.resultSequence)) {
                if (working.network.size() < kHealthySampleBound) {
                    working.network.push_back(challenge.networkLatencyMilliseconds);
                }
            } else {
                ++working.calibration.network.rejectedSamples;
            }
        }
        if (challenge.filesystemGenerated && challenge.filesystemObserved) {
            if (calibrationHealthy("filesystem-watch", challenge.issuedSequence,
                                   challenge.resultSequence)) {
                if (working.filesystem.size() < kHealthySampleBound) {
                    working.filesystem.push_back(challenge.filesystemLatencyMilliseconds);
                }
            } else {
                ++working.calibration.filesystem.rejectedSamples;
            }
        }
    }
    for (auto& [name, working] : healthyTemplateWorking) {
        (void)name;
        const std::size_t processRejected = working.calibration.process.rejectedSamples;
        const std::size_t networkRejected = working.calibration.network.rejectedSamples;
        const std::size_t filesystemRejected = working.calibration.filesystem.rejectedSamples;
        working.calibration.process = robustLatencyCalibration(working.process);
        working.calibration.network = robustLatencyCalibration(working.network);
        working.calibration.filesystem = robustLatencyCalibration(working.filesystem);
        working.calibration.process.rejectedSamples = processRejected;
        working.calibration.network.rejectedSamples = networkRejected;
        working.calibration.filesystem.rejectedSamples = filesystemRejected;
        ledger.challengeCalibration.byTemplate.push_back(std::move(working.calibration));
    }

    ledger.notes.push_back("Coverage v1 derives archive, process-identity, network, filesystem-watch, sensor-media-graph, and sensor-direct-device domains from observations already retained by Rescue; Active Coverage Challenge outcomes can conservatively degrade only the domains they actually exercise.");
    ledger.notes.push_back("Sensor coverage is observer coverage, not sensor-absence proof: media-graph coverage reflects the native PipeWire graph witness, while direct-device coverage separately reflects bounded /proc fd enumeration for ALSA/V4L2 bypass context.");
    ledger.notes.push_back("Successful challenges are calibration evidence only and never upgrade or erase independently recorded loss/degradation.");
    ledger.notes.push_back("Challenge misses affect sensor/telemetry trust only; challenge telemetry is excluded from ordinary entity-suspicion correlation and no-remote-network evidence evaluation.");
    ledger.notes.push_back("Per-template latency calibration uses clean successful samples only; median/MAD is reported from one sample onward, while a suggested grace window requires at least three samples and is median + max(250 ms, 4*MAD), capped at 60 seconds.");
    ledger.notes.push_back("Calibrated grace is race-window context only and is never compromise proof, a probability, or permission to erase recorded telemetry loss.");
    ledger.notes.push_back("A reconciled state means complementary event and enumerated-state views were active where applicable; it is not a claim of truth against unrestricted kernel compromise.");
    ledger.valid = true;
    return ledger;
}

ProvableAnswer proveNoNetworkActivity(const std::string& archiveDirectory,
                                      const NoNetworkClaim& claim,
                                      const CoverageLimits& limits) {
    ProvableAnswer answer;
    answer.coverage = buildCoverageLedger(archiveDirectory, limits);
    if (!answer.coverage.valid) {
        answer.blockers = answer.coverage.errors;
        answer.dependencies.push_back({"archive-coverage", ClaimDependencyState::Blocked,
            0U, 0U, "finalized archive and Coverage Ledger could not be verified", {}});
        return answer;
    }
    if (claim.pid <= 0 || claim.startTimeTicks == 0U) {
        answer.blockers.push_back("no-remote-network proof requires a positive PID and start-time identity");
        answer.dependencies.push_back({"exact-target-identity", ClaimDependencyState::Blocked,
            0U, 0U, "claim did not provide a valid exact PID/start-time identity", {}});
        return answer;
    }
    const std::uint64_t first = claim.firstSequence == 0U
        ? answer.coverage.archive.firstSequence : claim.firstSequence;
    const std::uint64_t last = claim.lastSequence == 0U
        ? answer.coverage.archive.lastSequence : claim.lastSequence;
    answer.firstSequence = first;
    answer.lastSequence = last;
    answer.claim = "exact PID " + std::to_string(claim.pid) + "/start " +
                   std::to_string(claim.startTimeTicks) +
                   " has no archived remote-endpoint network activity at sequences " +
                   std::to_string(first) + "-" + std::to_string(last);
    if (first < answer.coverage.archive.firstSequence ||
        last > answer.coverage.archive.lastSequence || first > last) {
        answer.blockers.push_back("requested sequence range is outside the verified archive coverage");
        answer.dependencies.push_back({"archive-coverage", ClaimDependencyState::Blocked,
            first, last, "requested claim interval is outside verified archive coverage", {}});
        answer.valid = true;
        return answer;
    }

    std::vector<std::string> archiveCoverageBlockers;
    std::vector<std::string> processCoverageBlockers;
    std::vector<std::string> networkCoverageBlockers;
    (void)rangeCovered(answer.coverage, "archive", first, last, archiveCoverageBlockers);
    (void)rangeCovered(answer.coverage, "process-identity", first, last, processCoverageBlockers);
    (void)rangeCovered(answer.coverage, "network", first, last, networkCoverageBlockers);

    ReplayArchive replay;
    std::vector<std::string> replayErrors;
    if (!prepareReplay(archiveDirectory, limits, replay, replayErrors)) {
        answer.blockers.insert(answer.blockers.end(), replayErrors.begin(), replayErrors.end());
        answer.dependencies.push_back({"archive-replay", ClaimDependencyState::Blocked,
            first, last, "archive could not be prepared for bounded proof replay", {}});
        answer.valid = true;
        return answer;
    }

    bool sawExactIdentity = false;
    std::optional<int> targetUid;
    std::set<std::string> ambiguityBlockers;
    std::uint64_t records = 0U;
    if (!replayObservations(archiveDirectory, limits, replay,
            [&](const Observation& observation) {
                if (observation.sequence < first || observation.sequence > last) return;
                if (observationMatchesIdentity(observation, claim.pid, claim.startTimeTicks)) {
                    sawExactIdentity = true;
                    if (observation.uid) targetUid = *observation.uid;
                }
                if (observation.source != "network" ||
                    isCoverageChallengeTelemetry(observation)) return;

                const auto burst = attribute(observation, "burst");
                if (burst && *burst == "true") {
                    ambiguityBlockers.insert(
                        "a network burst summary omitted per-socket detail inside the claim interval");
                }

                const auto remote = attribute(observation, "remote_endpoint");
                if (observation.pid && *observation.pid == claim.pid) {
                    const auto ticks = attribute(observation, "start_time_ticks");
                    if (!ticks) {
                        ambiguityBlockers.insert(
                            "network activity used the requested PID without a start-time identity");
                    } else {
                        std::uint64_t parsedTicks = 0U;
                        if (!parseUnsigned(*ticks, parsedTicks)) {
                            ambiguityBlockers.insert(
                                "network activity contains a malformed process start-time identity");
                        } else if (parsedTicks == claim.startTimeTicks && remote && !remote->empty()) {
                            answer.evidenceSequences.push_back(observation.sequence);
                        }
                    }
                }

                const auto attribution = attribute(observation, "attribution");
                const auto ownerCount = attribute(observation, "owner_count");
                const bool ownerUnavailable = (attribution && *attribution == "unavailable") ||
                    (ownerCount && *ownerCount == "0");
                if (ownerUnavailable) {
                    bool relevant = true;
                    const auto socketUid = attribute(observation, "socket_uid");
                    if (targetUid && socketUid) {
                        int parsedUid = -1;
                        if (parseInt(*socketUid, parsedUid) && parsedUid >= 0 &&
                            parsedUid != *targetUid) relevant = false;
                    }
                    if (relevant) {
                        ambiguityBlockers.insert(
                            "unattributed network activity could not be excluded for the target identity");
                    }
                }
            }, records, replayErrors)) {
        answer.blockers.insert(answer.blockers.end(), replayErrors.begin(), replayErrors.end());
        answer.dependencies.push_back({"archive-replay", ClaimDependencyState::Blocked,
            first, last, "archive changed or failed during bounded proof replay", {}});
        answer.valid = true;
        return answer;
    }

    answer.valid = true;
    answer.dependencies.push_back({"archive-coverage",
        archiveCoverageBlockers.empty() ? ClaimDependencyState::Satisfied : ClaimDependencyState::Blocked,
        first, last,
        archiveCoverageBlockers.empty() ? "verified finalized archive covers the complete claim interval"
                                        : archiveCoverageBlockers.front(), {}});
    answer.dependencies.push_back({"process-identity-coverage",
        processCoverageBlockers.empty() ? ClaimDependencyState::Satisfied : ClaimDependencyState::Blocked,
        first, last,
        processCoverageBlockers.empty() ? "process identity telemetry supports negative-claim reasoning throughout the interval"
                                        : processCoverageBlockers.front(), {}});
    answer.dependencies.push_back({"network-coverage",
        networkCoverageBlockers.empty() ? ClaimDependencyState::Satisfied : ClaimDependencyState::Blocked,
        first, last,
        networkCoverageBlockers.empty() ? "network telemetry supports negative-claim reasoning throughout the interval"
                                        : networkCoverageBlockers.front(), {}});
    answer.dependencies.push_back({"exact-target-identity",
        sawExactIdentity ? ClaimDependencyState::Satisfied : ClaimDependencyState::Blocked,
        first, last,
        sawExactIdentity ? "the requested PID/start-time identity is present in the claim interval"
                         : "the requested exact PID/start-time identity was not observed inside the claim interval", {}});
    answer.dependencies.push_back({"network-attribution-clarity",
        ambiguityBlockers.empty() ? ClaimDependencyState::Satisfied : ClaimDependencyState::Blocked,
        first, last,
        ambiguityBlockers.empty() ? "no relevant PID-only, unattributed, malformed, or summarized network ambiguity blocks the claim"
                                  : *ambiguityBlockers.begin(), {}});
    answer.dependencies.push_back({"contradicting-network-evidence",
        answer.evidenceSequences.empty() ? ClaimDependencyState::Satisfied : ClaimDependencyState::Contradicted,
        first, last,
        answer.evidenceSequences.empty() ? "no exact-identity remote-endpoint network observation contradicts the claim"
                                         : "exact-identity remote-endpoint network evidence contradicts the negative claim",
        answer.evidenceSequences});

    if (!answer.evidenceSequences.empty()) {
        answer.status = ProvableAnswerStatus::Disproven;
        answer.notes.push_back("Positive exact-identity network evidence disproves the negative claim even if another coverage dependency is degraded.");
        return answer;
    }

    answer.blockers.insert(answer.blockers.end(), archiveCoverageBlockers.begin(), archiveCoverageBlockers.end());
    answer.blockers.insert(answer.blockers.end(), processCoverageBlockers.begin(), processCoverageBlockers.end());
    answer.blockers.insert(answer.blockers.end(), networkCoverageBlockers.begin(), networkCoverageBlockers.end());
    answer.blockers.insert(answer.blockers.end(), ambiguityBlockers.begin(), ambiguityBlockers.end());
    if (!sawExactIdentity) {
        answer.blockers.push_back(
            "the requested exact PID/start-time identity was not observed inside the claim interval");
    }

    if (answer.blockers.empty()) {
        answer.status = ProvableAnswerStatus::ProvenWithinCoverage;
        answer.notes.push_back(
            "The result proves absence only within the verified archive and the recorded reconciled process/network coverage; it is not proof against unrestricted kernel compromise or uninstrumented activity.");
        answer.notes.push_back(
            "Synthetic Active Coverage Challenge traffic is calibration evidence and is excluded from ordinary entity network-proof evidence/ambiguity evaluation.");
    } else {
        answer.status = ProvableAnswerStatus::Indeterminate;
    }
    return answer;
}

} // namespace rescue
