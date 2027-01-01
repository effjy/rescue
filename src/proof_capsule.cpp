#include "rescue/proof_capsule.hpp"

#include "rescue/evidence.hpp"
#include "rescue/execution_provenance_epoch.hpp"
#include "rescue/observation.hpp"
#include "rescue/trust_posture.hpp"
#include "rescue/version.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <vector>
#include <zlib.h>

namespace rescue {
namespace {

namespace fs = std::filesystem;

constexpr std::uint64_t kMaximumCapsuleBytes = 8U * 1024U * 1024U;
constexpr std::size_t kMaximumCapsuleLineBytes = 2U * 1024U * 1024U;
constexpr std::size_t kMaximumCapsuleLines = 16384U;
constexpr std::size_t kMaximumCapsuleSegments = 4096U;
constexpr std::size_t kMaximumCapsuleDependencies = 128U;
constexpr std::size_t kMaximumCapsuleEvidence = 4096U;
constexpr std::size_t kMaximumCapsuleContextRecords = 4096U;

struct SourceSegmentCommitment {
    std::uint64_t index{0U};
    std::string fileName;
    std::string sha256;
};

struct SourceCommitment {
    std::string sessionManifestSha256;
    std::string fingerprint;
    std::vector<SourceSegmentCommitment> segments;
};

struct EvidenceBinding {
    std::string sha256;
    std::string status{"none"};
};

struct PrincipalEpochBinding {
    std::string status{"unavailable"};
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t epochId{0U};
    std::uint64_t revision{0U};
    std::uint64_t checkpointSequence{0U};
    std::uint64_t observerStartSequence{0U};
    std::string epochState{"unavailable"};
    std::string provenanceCondition{"unavailable"};
    std::string bootId;
    std::string witness{kExecutionProvenanceEpochRelationCheckpointWitness};
    std::string reason;
};

struct ParsedHeader {
    std::uint32_t schemaVersion{0U};
    std::string producer;
    int pid{-1};
    std::uint64_t startTimeTicks{0U};
    std::uint64_t firstSequence{0U};
    std::uint64_t lastSequence{0U};
    std::string result;
    std::string sourceFingerprint;
    EvidenceBinding evidenceBinding;
};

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
                    static constexpr char hex[] = "0123456789abcdef";
                    output << "\\u00" << hex[(character >> 4U) & 0x0fU]
                           << hex[character & 0x0fU];
                } else {
                    output << static_cast<char>(character);
                }
        }
    }
    return output.str();
}

bool isLowerHexSha256(const std::string& value) {
    if (value.size() != 64U) return false;
    return std::all_of(value.begin(), value.end(), [](char character) {
        return (character >= '0' && character <= '9') ||
               (character >= 'a' && character <= 'f');
    });
}

bool safeRegularFile(const fs::path& path, std::string& error) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        error = "could not stat proof source '" + path.string() + "': " +
                std::string(std::strerror(errno));
        return false;
    }
    if (S_ISLNK(status.st_mode) || !S_ISREG(status.st_mode)) {
        error = "proof source is not a regular no-follow file: " + path.string();
        return false;
    }
    return true;
}

bool collectSourceCommitment(const std::string& archiveDirectory,
                             SourceCommitment& commitment,
                             std::string& error) {
    const fs::path root(archiveDirectory);
    const fs::path manifest = root / "session.json";
    if (!safeRegularFile(manifest, error)) return false;
    commitment.sessionManifestSha256 = evidenceFileSha256(manifest.string());
    if (!isLowerHexSha256(commitment.sessionManifestSha256)) {
        error = "could not hash session.json for Proof Capsule source binding";
        return false;
    }

    std::vector<fs::path> segments;
    std::error_code iterationError;
    for (fs::directory_iterator iterator(root, fs::directory_options::skip_permission_denied,
                                         iterationError), end;
         !iterationError && iterator != end; iterator.increment(iterationError)) {
        const std::string name = iterator->path().filename().string();
        if (name.rfind("events-", 0U) == 0U && name.size() > 16U &&
            name.substr(name.size() - 9U) == ".jsonl.gz") {
            segments.push_back(iterator->path());
            if (segments.size() > kMaximumCapsuleSegments) {
                error = "Proof Capsule source exceeds the segment commitment bound";
                return false;
            }
        }
    }
    if (iterationError) {
        error = "could not enumerate Proof Capsule source archive: " + iterationError.message();
        return false;
    }
    std::sort(segments.begin(), segments.end());
    if (segments.empty()) {
        error = "Proof Capsule source archive contains no event segments";
        return false;
    }

    std::ostringstream fingerprint;
    fingerprint << "session.json:" << commitment.sessionManifestSha256 << '\n';
    commitment.segments.clear();
    for (std::size_t index = 0U; index < segments.size(); ++index) {
        std::string fileError;
        if (!safeRegularFile(segments[index], fileError)) {
            error = fileError;
            return false;
        }
        const std::string digest = evidenceFileSha256(segments[index].string());
        if (!isLowerHexSha256(digest)) {
            error = "could not hash Proof Capsule archive segment: " + segments[index].string();
            return false;
        }
        SourceSegmentCommitment segment;
        segment.index = static_cast<std::uint64_t>(index);
        segment.fileName = segments[index].filename().string();
        segment.sha256 = digest;
        commitment.segments.push_back(segment);
        fingerprint << segment.index << ':' << segment.fileName << ':' << segment.sha256 << '\n';
    }
    commitment.fingerprint = evidenceSha256(fingerprint.str());
    if (!isLowerHexSha256(commitment.fingerprint)) {
        error = "could not compute Proof Capsule archive fingerprint";
        return false;
    }
    return true;
}

bool readBoundedGzipLine(gzFile stream, std::string& line, std::size_t maximumBytes,
                         std::string& error) {
    line.clear();
    char buffer[16384];
    while (true) {
        char* result = ::gzgets(stream, buffer, static_cast<int>(sizeof(buffer)));
        if (!result) {
            int code = Z_OK;
            const char* message = ::gzerror(stream, &code);
            if (code != Z_OK && code != Z_STREAM_END) {
                error = std::string("gzip read failure while deriving provenance-epoch binding: ") +
                        (message ? message : "unknown zlib error");
                return false;
            }
            return !line.empty();
        }
        line += buffer;
        if (!line.empty() && line.back() == '\n') return true;
        if (line.size() > maximumBytes) {
            error = "archive observation exceeds the configured line bound while deriving provenance-epoch binding";
            return false;
        }
    }
}

bool parseUnsignedDecimal(const std::string& text, std::uint64_t& value) {
    if (text.empty()) return false;
    std::uint64_t parsed = 0U;
    const auto conversion = std::from_chars(text.data(), text.data() + text.size(), parsed, 10);
    if (conversion.ec != std::errc{} || conversion.ptr != text.data() + text.size()) return false;
    value = parsed;
    return true;
}

bool derivePrincipalEpochBinding(const std::string& archiveDirectory,
                                 const NoNetworkClaim& claim,
                                 const SourceCommitment& source,
                                 const CoverageLimits& limits,
                                 PrincipalEpochBinding& binding,
                                 std::string& error) {
    binding = PrincipalEpochBinding{};
    binding.pid = claim.pid;
    binding.startTimeTicks = claim.startTimeTicks;
    binding.reason =
        "no exact provenance-epoch relation checkpoint at or after the claim interval was observed";

    std::uint64_t recordsScanned = 0U;
    bool foundCandidate = false;
    for (const auto& segment : source.segments) {
        const fs::path path = fs::path(archiveDirectory) / segment.fileName;
        gzFile stream = ::gzopen(path.c_str(), "rb");
        if (!stream) {
            error = "could not open archive segment while deriving provenance-epoch binding: " +
                    path.string();
            return false;
        }
        std::string line;
        std::string readError;
        bool firstLine = true;
        while (readBoundedGzipLine(stream, line, limits.maximumArchiveLineBytes, readError)) {
            if (firstLine) {
                firstLine = false;
                continue;
            }
            if (!line.empty() && line.back() == '\n') line.pop_back();
            if (line.empty()) continue;
            if (++recordsScanned > limits.maximumArchiveRecords) {
                (void)::gzclose(stream);
                error = "archive exceeds the configured record bound while deriving provenance-epoch binding";
                return false;
            }
            const auto parsed = observationFromJson(line);
            if (!parsed.observation) {
                (void)::gzclose(stream);
                error = "invalid observation while deriving provenance-epoch binding: " + parsed.error;
                return false;
            }
            const Observation& observation = *parsed.observation;
            if (observation.sequence < claim.lastSequence ||
                observation.source != "provenance-epoch" || !observation.pid ||
                *observation.pid != claim.pid) continue;
            const auto checkpoint = observation.attributes.find(
                "provenance_epoch_relation_checkpoint");
            if (checkpoint == observation.attributes.end() || checkpoint->second != "true") continue;
            const auto checkpointSchema = observation.attributes.find(
                "provenance_epoch_relation_checkpoint_schema");
            const auto checkpointWitness = observation.attributes.find(
                "provenance_epoch_relation_checkpoint_witness");
            if (checkpointSchema == observation.attributes.end() ||
                checkpointWitness == observation.attributes.end() ||
                checkpointSchema->second !=
                    std::to_string(kExecutionProvenanceEpochRelationCheckpointSchemaVersion) ||
                checkpointWitness->second != kExecutionProvenanceEpochRelationCheckpointWitness) {
                (void)::gzclose(stream);
                error = "provenance-epoch relation checkpoint has an unsupported witness/schema";
                return false;
            }
            const auto start = observation.attributes.find("start_time_ticks");
            if (start == observation.attributes.end()) continue;
            std::uint64_t startTicks = 0U;
            if (!parseUnsignedDecimal(start->second, startTicks)) {
                (void)::gzclose(stream);
                error = "malformed start_time_ticks in provenance-epoch relation checkpoint";
                return false;
            }
            if (startTicks != claim.startTimeTicks) continue;

            foundCandidate = true;
            binding.checkpointSequence = observation.sequence;
            const auto epochId = observation.attributes.find("provenance_epoch_id");
            const auto revision = observation.attributes.find("provenance_epoch_revision");
            const auto observerStart = observation.attributes.find(
                "provenance_epoch_observer_start_sequence");
            const auto epochState = observation.attributes.find("provenance_epoch_state");
            const auto condition = observation.attributes.find("provenance_condition");
            const auto bootId = observation.attributes.find("boot_id");
            if (epochId == observation.attributes.end() ||
                revision == observation.attributes.end() ||
                observerStart == observation.attributes.end() ||
                epochState == observation.attributes.end() ||
                condition == observation.attributes.end() ||
                bootId == observation.attributes.end()) {
                (void)::gzclose(stream);
                error = "provenance-epoch relation checkpoint is missing required binding fields";
                return false;
            }
            if (!parseUnsignedDecimal(epochId->second, binding.epochId) ||
                !parseUnsignedDecimal(revision->second, binding.revision) ||
                !parseUnsignedDecimal(observerStart->second, binding.observerStartSequence)) {
                (void)::gzclose(stream);
                error = "provenance-epoch relation checkpoint contains malformed numeric binding fields";
                return false;
            }
            binding.epochState = epochState->second;
            binding.provenanceCondition = condition->second;
            binding.bootId = bootId->second;

            if (binding.epochId == 0U || binding.revision == 0U ||
                binding.observerStartSequence == 0U || binding.bootId.empty()) {
                binding.status = "unavailable";
                binding.epochId = 0U;
                binding.revision = 0U;
                binding.reason =
                    "the provenance-epoch checkpoint lacks a complete nonzero exact binding witness";
            } else if (binding.observerStartSequence > claim.firstSequence) {
                binding.status = "unavailable";
                binding.epochId = 0U;
                binding.revision = 0U;
                binding.reason =
                    "the claim interval begins before the checkpointed epoch was observed to start";
            } else if (binding.epochState == "indeterminate" ||
                       binding.provenanceCondition == "indeterminate") {
                binding.status = "unavailable";
                binding.epochId = 0U;
                binding.revision = 0U;
                binding.reason =
                    "the exact principal's provenance epoch is indeterminate at the supporting checkpoint";
            } else if ((binding.epochState != "bound" && binding.epochState != "degraded") ||
                       (binding.provenanceCondition != "coherent" &&
                        binding.provenanceCondition != "divergent")) {
                (void)::gzclose(stream);
                error = "provenance-epoch relation checkpoint contains unsupported state values";
                return false;
            } else {
                binding.status = "bound";
                binding.reason =
                    "the exact principal has one checkpointed provenance epoch whose observer-start boundary covers the complete claim interval; this is a provenance binding, not authorization, benignity, causality, or complete process history";
            }
            (void)::gzclose(stream);
            return true;
        }
        if (!readError.empty()) {
            (void)::gzclose(stream);
            error = readError;
            return false;
        }
        if (::gzclose(stream) != Z_OK) {
            error = "could not close archive segment while deriving provenance-epoch binding";
            return false;
        }
    }
    if (!foundCandidate) {
        binding.status = "unavailable";
        binding.epochId = 0U;
        binding.revision = 0U;
        binding.checkpointSequence = 0U;
        binding.observerStartSequence = 0U;
        binding.epochState = "unavailable";
        binding.provenanceCondition = "unavailable";
        binding.bootId.clear();
    }
    return true;
}

bool buildEvidenceBinding(const std::string& indexPath, const std::string& publicKeyPath,
                          EvidenceBinding& binding, std::string& error) {
    binding = EvidenceBinding{};
    if (indexPath.empty()) return true;
    std::string summary;
    std::string reportOverride;
    const fs::path indexFile(indexPath);
    const std::string indexName = indexFile.filename().string();
    const std::string suffix = ".evidence.index.json";
    if (indexName.size() > suffix.size() &&
        indexName.substr(indexName.size() - suffix.size()) == suffix) {
        const fs::path siblingReport = indexFile.parent_path() /
            indexName.substr(0U, indexName.size() - suffix.size());
        std::string siblingError;
        if (safeRegularFile(siblingReport, siblingError)) reportOverride = siblingReport.string();
    }
    if (!verifyEvidenceIndex(indexPath, publicKeyPath, summary, error, reportOverride, true)) {
        error = "Evidence index binding verification failed: " + error;
        return false;
    }
    binding.sha256 = evidenceFileSha256(indexPath);
    if (!isLowerHexSha256(binding.sha256)) {
        error = "could not hash verified Evidence index for Proof Capsule binding";
        return false;
    }
    if (summary.find("SIGNED/VALID INDEX") != std::string::npos) {
        binding.status = "signed-valid";
    } else if (summary.find("UNSIGNED/INTERNALLY VALID INDEX") != std::string::npos) {
        binding.status = "internally-valid-unsigned";
    } else {
        error = "verified Evidence index returned an unsupported authentication status";
        return false;
    }
    return true;
}

std::string headerLine(const ProvableAnswer& answer, const NoNetworkClaim& claim,
                       const SourceCommitment& source, const EvidenceBinding& evidenceBinding,
                       const std::string& producer, std::uint32_t schemaVersion) {
    std::ostringstream output;
    output << "{\"record\":\"header\",\"format\":\"rescue-proof-capsule\""
           << ",\"schema_version\":" << schemaVersion
           << ",\"producer\":\"" << jsonEscape(producer) << "\""
           << ",\"derivation\":\"no-remote-network-v1\""
           << ",\"claim_type\":\"no-remote-network\""
           << ",\"pid\":" << claim.pid
           << ",\"start_time_ticks\":" << claim.startTimeTicks
           << ",\"first_sequence\":" << answer.firstSequence
           << ",\"last_sequence\":" << answer.lastSequence
           << ",\"result\":\"" << provableAnswerStatusName(answer.status) << "\""
           << ",\"archive_producer\":\"" << jsonEscape(answer.coverage.archive.rescueVersion) << "\""
           << ",\"archive_host\":\"" << jsonEscape(answer.coverage.archive.host) << "\""
           << ",\"archive_records\":" << answer.coverage.archive.records
           << ",\"archive_segments\":" << answer.coverage.archive.segments
           << ",\"archive_first_sequence\":" << answer.coverage.archive.firstSequence
           << ",\"archive_last_sequence\":" << answer.coverage.archive.lastSequence
           << ",\"session_manifest_sha256\":\"" << source.sessionManifestSha256 << "\""
           << ",\"source_fingerprint\":\"" << source.fingerprint << "\""
           << ",\"evidence_index_sha256\":\"" << evidenceBinding.sha256 << "\""
           << ",\"evidence_index_status\":\"" << evidenceBinding.status << "\"}";
    return output.str();
}

std::vector<std::string> canonicalPayloadLines(const ProvableAnswer& answer,
                                                const NoNetworkClaim& claim,
                                                const SourceCommitment& source,
                                                const EvidenceBinding& evidenceBinding,
                                                const std::string& producer,
                                                std::uint32_t schemaVersion,
                                                const TrustPostureReport* trustPosture,
                                                const PrincipalEpochBinding* epochBinding) {
    std::vector<std::string> lines;
    lines.reserve(16U + source.segments.size() + answer.dependencies.size() +
                  answer.evidenceSequences.size() + answer.blockers.size() +
                  answer.notes.size() + answer.coverage.intervals.size() +
                  answer.coverage.challenges.size());
    lines.push_back(headerLine(answer, claim, source, evidenceBinding, producer, schemaVersion));

    for (const auto& segment : source.segments) {
        std::ostringstream output;
        output << "{\"record\":\"archive-segment\",\"index\":" << segment.index
               << ",\"file\":\"" << jsonEscape(segment.fileName) << "\""
               << ",\"sha256\":\"" << segment.sha256 << "\"}";
        lines.push_back(output.str());
    }

    {
        std::ostringstream output;
        output << "{\"record\":\"claim-node\",\"id\":\"claim\""
               << ",\"state\":\"" << provableAnswerStatusName(answer.status) << "\""
               << ",\"summary\":\"" << jsonEscape(answer.claim) << "\"}";
        lines.push_back(output.str());
    }

    if (schemaVersion >= 3U && epochBinding != nullptr) {
        std::ostringstream output;
        output << "{\"record\":\"principal-provenance-epoch\""
               << ",\"binding\":\"" << jsonEscape(epochBinding->status) << "\""
               << ",\"pid\":" << claim.pid
               << ",\"start_time_ticks\":" << claim.startTimeTicks
               << ",\"claim_first_sequence\":" << answer.firstSequence
               << ",\"claim_last_sequence\":" << answer.lastSequence
               << ",\"epoch_id\":" << epochBinding->epochId
               << ",\"revision\":" << epochBinding->revision
               << ",\"checkpoint_sequence\":" << epochBinding->checkpointSequence
               << ",\"observer_start_sequence\":" << epochBinding->observerStartSequence
               << ",\"epoch_state\":\"" << jsonEscape(epochBinding->epochState) << "\""
               << ",\"provenance_condition\":\""
               << jsonEscape(epochBinding->provenanceCondition) << "\""
               << ",\"boot_id\":\"" << jsonEscape(epochBinding->bootId) << "\""
               << ",\"witness\":\"" << jsonEscape(epochBinding->witness) << "\""
               << ",\"interpretation\":\"exact_epoch_binding_not_authorization_or_complete_process_history\""
               << ",\"reason\":\"" << jsonEscape(epochBinding->reason) << "\"}";
        lines.push_back(output.str());
    }

    for (const auto& dependency : answer.dependencies) {
        std::ostringstream output;
        output << "{\"record\":\"dependency\",\"id\":\"" << jsonEscape(dependency.id) << "\""
               << ",\"state\":\"" << claimDependencyStateName(dependency.state) << "\""
               << ",\"first_sequence\":" << dependency.firstSequence
               << ",\"last_sequence\":" << dependency.lastSequence
               << ",\"summary\":\"" << jsonEscape(dependency.summary) << "\"}";
        lines.push_back(output.str());
        std::ostringstream edge;
        edge << "{\"record\":\"edge\",\"from\":\"claim\",\"to\":\""
             << jsonEscape(dependency.id) << "\"}";
        lines.push_back(edge.str());
        for (const std::uint64_t sequence : dependency.evidenceSequences) {
            std::ostringstream evidence;
            evidence << "{\"record\":\"dependency-evidence\",\"dependency\":\""
                     << jsonEscape(dependency.id) << "\",\"sequence\":" << sequence << "}";
            lines.push_back(evidence.str());
        }
    }

    for (const auto& interval : answer.coverage.intervals) {
        // no-remote-network-v1 depends only on process/network coverage. Keep
        // unrelated future Coverage Ledger domains out of capsule v1 so older
        // capsules replay canonically as the ledger grows.
        if (interval.domain != "archive" && interval.domain != "process-identity" &&
            interval.domain != "network") continue;
        if (interval.lastSequence < answer.firstSequence ||
            interval.firstSequence > answer.lastSequence) continue;
        std::ostringstream output;
        output << "{\"record\":\"coverage\",\"domain\":\"" << jsonEscape(interval.domain) << "\""
               << ",\"state\":\"" << coverageStateName(interval.state) << "\""
               << ",\"first_sequence\":" << std::max(answer.firstSequence, interval.firstSequence)
               << ",\"last_sequence\":" << std::min(answer.lastSequence, interval.lastSequence)
               << ",\"reason\":\"" << jsonEscape(interval.reason) << "\"}";
        lines.push_back(output.str());
    }

    std::size_t contextRecords = 0U;
    for (const auto& challenge : answer.coverage.challenges) {
        if (challenge.resultSequence < answer.firstSequence ||
            challenge.issuedSequence > answer.lastSequence) continue;
        if (++contextRecords > kMaximumCapsuleContextRecords) break;
        std::ostringstream output;
        output << "{\"record\":\"calibration\",\"challenge_id\":\""
               << jsonEscape(challenge.challengeId) << "\",\"template\":\""
               << jsonEscape(challenge.templateName) << "\",\"status\":\""
               << jsonEscape(challenge.status) << "\",\"issued_sequence\":"
               << challenge.issuedSequence << ",\"result_sequence\":" << challenge.resultSequence
               << ",\"process_generated\":" << (challenge.processGenerated ? "true" : "false")
               << ",\"process_observed\":" << (challenge.processObserved ? "true" : "false")
               << ",\"network_generated\":" << (challenge.networkGenerated ? "true" : "false")
               << ",\"network_observed\":" << (challenge.networkObserved ? "true" : "false");
        if (challenge.templateName == "tmpfs-file-lifecycle-v1") {
            output << ",\"filesystem_generated\":"
                   << (challenge.filesystemGenerated ? "true" : "false")
                   << ",\"filesystem_observed\":"
                   << (challenge.filesystemObserved ? "true" : "false")
                   << ",\"filesystem_latency_ms\":"
                   << challenge.filesystemLatencyMilliseconds;
        }
        output << ",\"cleanup\":\"" << jsonEscape(challenge.cleanupResult) << "\"}";
        lines.push_back(output.str());
    }

    if (schemaVersion >= 2U && trustPosture != nullptr) {
        for (const auto& epoch : trustPosture->sensorEpochs) {
            std::ostringstream output;
            output << "{\"record\":\"sensor-epoch\",\"id\":\""
                   << jsonEscape(epoch.id) << "\",\"sequence\":" << epoch.sequence
                   << ",\"detail\":\"" << jsonEscape(epoch.detail) << "\"}";
            lines.push_back(output.str());
        }
        for (const auto& fact : trustPosture->facts) {
            std::ostringstream output;
            output << "{\"record\":\"trust-fact\",\"id\":\""
                   << jsonEscape(fact.id) << "\",\"state\":\""
                   << trustFactStateName(fact.state) << "\",\"value\":\""
                   << jsonEscape(fact.value) << "\",\"source\":\""
                   << jsonEscape(fact.source) << "\",\"detail\":\""
                   << jsonEscape(fact.detail) << "\"}";
            lines.push_back(output.str());
        }
        for (const auto& epoch : trustPosture->collectorEpochs) {
            std::ostringstream output;
            output << "{\"record\":\"collector-epoch\",\"session_id\":\""
                   << jsonEscape(epoch.sessionId) << "\",\"first_sequence\":"
                   << epoch.firstSequence << ",\"started_unix_ms\":" << epoch.startedUnixMs
                   << ",\"state\":\"" << jsonEscape(epoch.state) << "\"}";
            lines.push_back(output.str());
        }
    }

    for (const std::uint64_t sequence : answer.evidenceSequences) {
        std::ostringstream output;
        output << "{\"record\":\"contradicting-evidence\",\"sequence\":" << sequence << "}";
        lines.push_back(output.str());
    }
    for (const auto& blocker : answer.blockers) {
        lines.push_back("{\"record\":\"blocker\",\"text\":\"" + jsonEscape(blocker) + "\"}");
    }
    for (const auto& note : answer.notes) {
        lines.push_back("{\"record\":\"note\",\"text\":\"" + jsonEscape(note) + "\"}");
    }
    return lines;
}

std::string payloadBytes(const std::vector<std::string>& lines) {
    std::string bytes;
    std::size_t total = 0U;
    for (const auto& line : lines) total += line.size() + 1U;
    bytes.reserve(total);
    for (const auto& line : lines) {
        bytes.append(line);
        bytes.push_back('\n');
    }
    return bytes;
}

bool writePrivateFile(const std::string& path, const std::string& bytes, bool force,
                      std::string& error) {
    int flags = O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW;
    flags |= force ? O_TRUNC : O_EXCL;
    const int descriptor = ::open(path.c_str(), flags, S_IRUSR | S_IWUSR);
    if (descriptor < 0) {
        error = "could not create Proof Capsule '" + path + "': " + std::strerror(errno);
        return false;
    }
    bool ok = true;
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        const ssize_t count = ::write(descriptor, bytes.data() + offset, bytes.size() - offset);
        if (count > 0) {
            offset += static_cast<std::size_t>(count);
            continue;
        }
        if (count < 0 && errno == EINTR) continue;
        error = "could not write Proof Capsule '" + path + "': " +
                std::string(count < 0 ? std::strerror(errno) : "short zero-length write");
        ok = false;
        break;
    }
    if (ok && ::fchmod(descriptor, S_IRUSR | S_IWUSR) != 0) {
        error = "could not enforce mode 0600 on Proof Capsule '" + path + "': " +
                std::strerror(errno);
        ok = false;
    }
    if (::close(descriptor) != 0 && ok) {
        error = "could not close Proof Capsule '" + path + "': " + std::strerror(errno);
        ok = false;
    }
    if (!ok) (void)::unlink(path.c_str());
    return ok;
}

std::optional<std::string_view> fieldValue(std::string_view line, std::string_view key) {
    const std::string marker = "\"" + std::string(key) + "\"";
    const std::size_t keyPosition = line.find(marker);
    if (keyPosition == std::string_view::npos) return std::nullopt;
    const std::size_t colon = line.find(':', keyPosition + marker.size());
    if (colon == std::string_view::npos) return std::nullopt;
    std::size_t begin = colon + 1U;
    while (begin < line.size() && std::isspace(static_cast<unsigned char>(line[begin]))) ++begin;
    std::size_t end = begin;
    if (begin < line.size() && line[begin] == '"') {
        bool escaped = false;
        ++end;
        for (; end < line.size(); ++end) {
            const char character = line[end];
            if (escaped) { escaped = false; continue; }
            if (character == '\\') { escaped = true; continue; }
            if (character == '"') { ++end; break; }
        }
    } else {
        while (end < line.size() && line[end] != ',' && line[end] != '}' && line[end] != ']') ++end;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(line[end - 1U]))) --end;
    return line.substr(begin, end - begin);
}

int hexValue(char character) {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

bool parseHexCodeUnit(std::string_view text, std::size_t begin, std::uint32_t& codeUnit) {
    if (begin + 4U > text.size()) return false;
    codeUnit = 0U;
    for (std::size_t offset = 0U; offset < 4U; ++offset) {
        const int value = hexValue(text[begin + offset]);
        if (value < 0) return false;
        codeUnit = (codeUnit << 4U) | static_cast<std::uint32_t>(value);
    }
    return true;
}

bool appendUtf8(std::uint32_t codePoint, std::string& value) {
    if (codePoint > 0x10ffffU || (codePoint >= 0xd800U && codePoint <= 0xdfffU)) return false;
    if (codePoint <= 0x7fU) value.push_back(static_cast<char>(codePoint));
    else if (codePoint <= 0x7ffU) {
        value.push_back(static_cast<char>(0xc0U | (codePoint >> 6U)));
        value.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    } else if (codePoint <= 0xffffU) {
        value.push_back(static_cast<char>(0xe0U | (codePoint >> 12U)));
        value.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3fU)));
        value.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    } else {
        value.push_back(static_cast<char>(0xf0U | (codePoint >> 18U)));
        value.push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3fU)));
        value.push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3fU)));
        value.push_back(static_cast<char>(0x80U | (codePoint & 0x3fU)));
    }
    return true;
}

bool parseJsonString(std::string_view text, std::string& value) {
    if (text.size() < 2U || text.front() != '"' || text.back() != '"') return false;
    value.clear();
    for (std::size_t index = 1U; index + 1U < text.size(); ++index) {
        const char character = text[index];
        if (character != '\\') {
            if (static_cast<unsigned char>(character) < 0x20U) return false;
            value.push_back(character);
            continue;
        }
        if (++index + 1U >= text.size()) return false;
        const char escaped = text[index];
        switch (escaped) {
            case '"': value.push_back('"'); break;
            case '\\': value.push_back('\\'); break;
            case '/': value.push_back('/'); break;
            case 'b': value.push_back('\b'); break;
            case 'f': value.push_back('\f'); break;
            case 'n': value.push_back('\n'); break;
            case 'r': value.push_back('\r'); break;
            case 't': value.push_back('\t'); break;
            case 'u': {
                std::uint32_t first = 0U;
                if (!parseHexCodeUnit(text, index + 1U, first)) return false;
                index += 4U;
                std::uint32_t codePoint = first;
                if (first >= 0xd800U && first <= 0xdbffU) {
                    if (index + 6U >= text.size() || text[index + 1U] != '\\' ||
                        text[index + 2U] != 'u') return false;
                    std::uint32_t second = 0U;
                    if (!parseHexCodeUnit(text, index + 3U, second) ||
                        second < 0xdc00U || second > 0xdfffU) return false;
                    codePoint = 0x10000U + ((first - 0xd800U) << 10U) + (second - 0xdc00U);
                    index += 6U;
                } else if (first >= 0xdc00U && first <= 0xdfffU) return false;
                if (!appendUtf8(codePoint, value)) return false;
                break;
            }
            default: return false;
        }
    }
    return true;
}

template <typename Integer>
bool parseInteger(std::string_view text, Integer& value) {
    if (text.empty()) return false;
    Integer parsed{};
    const char* begin = text.data();
    const char* end = text.data() + text.size();
    const auto conversion = std::from_chars(begin, end, parsed, 10);
    if (conversion.ec != std::errc{} || conversion.ptr != end) return false;
    value = parsed;
    return true;
}

bool extractString(std::string_view line, std::string_view key, std::string& value) {
    const auto field = fieldValue(line, key);
    return field && parseJsonString(*field, value);
}

template <typename Integer>
bool extractInteger(std::string_view line, std::string_view key, Integer& value) {
    const auto field = fieldValue(line, key);
    return field && parseInteger(*field, value);
}

bool readCapsule(const std::string& path, std::vector<std::string>& lines,
                 std::string& bytes, std::string& error) {
    struct stat status{};
    if (::lstat(path.c_str(), &status) != 0) {
        error = "could not stat Proof Capsule: " + std::string(std::strerror(errno));
        return false;
    }
    if (S_ISLNK(status.st_mode) || !S_ISREG(status.st_mode)) {
        error = "Proof Capsule must be a regular no-follow file";
        return false;
    }
    if (status.st_size <= 0 || static_cast<std::uint64_t>(status.st_size) > kMaximumCapsuleBytes) {
        error = "Proof Capsule size is outside the 1-byte to 8-MiB safety bound";
        return false;
    }
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        error = "could not open Proof Capsule";
        return false;
    }
    bytes.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
    if (bytes.empty() || bytes.back() != '\n') {
        error = "Proof Capsule must end with a newline";
        return false;
    }
    lines.clear();
    std::istringstream stream(bytes);
    std::string line;
    while (std::getline(stream, line)) {
        if (line.empty() || line.size() > kMaximumCapsuleLineBytes) {
            error = "Proof Capsule contains an empty or over-bound record";
            return false;
        }
        lines.push_back(line);
        if (lines.size() > kMaximumCapsuleLines) {
            error = "Proof Capsule exceeds the record-count safety bound";
            return false;
        }
    }
    if (lines.size() < 3U) {
        error = "Proof Capsule is missing required records";
        return false;
    }
    return true;
}

bool parseHeader(const std::string& line, ParsedHeader& header, std::string& error) {
    std::string record;
    std::string format;
    std::uint64_t schema = 0U;
    std::string derivation;
    std::string claimType;
    if (!extractString(line, "record", record) || record != "header" ||
        !extractString(line, "format", format) || format != "rescue-proof-capsule" ||
        !extractInteger(line, "schema_version", schema) ||
        (schema != kProofCapsuleSchemaVersionV1 && schema != kProofCapsuleSchemaVersionV2 &&
         schema != kProofCapsuleSchemaVersion) ||
        !extractString(line, "producer", header.producer) || header.producer.empty() ||
        header.producer.size() > 64U ||
        !extractString(line, "derivation", derivation) || derivation != "no-remote-network-v1" ||
        !extractString(line, "claim_type", claimType) || claimType != "no-remote-network" ||
        !extractInteger(line, "pid", header.pid) || header.pid <= 0 ||
        !extractInteger(line, "start_time_ticks", header.startTimeTicks) || header.startTimeTicks == 0U ||
        !extractInteger(line, "first_sequence", header.firstSequence) || header.firstSequence == 0U ||
        !extractInteger(line, "last_sequence", header.lastSequence) ||
        header.lastSequence < header.firstSequence ||
        !extractString(line, "result", header.result) ||
        !extractString(line, "source_fingerprint", header.sourceFingerprint) ||
        !isLowerHexSha256(header.sourceFingerprint) ||
        !extractString(line, "evidence_index_sha256", header.evidenceBinding.sha256) ||
        !extractString(line, "evidence_index_status", header.evidenceBinding.status)) {
        error = "Proof Capsule header is malformed or unsupported";
        return false;
    }
    header.schemaVersion = static_cast<std::uint32_t>(schema);
    if (header.result != "PROVEN-WITHIN-COVERAGE" && header.result != "DISPROVEN" &&
        header.result != "INDETERMINATE") {
        error = "Proof Capsule header contains an unsupported result state";
        return false;
    }
    if (header.evidenceBinding.status == "none") {
        if (!header.evidenceBinding.sha256.empty()) {
            error = "Proof Capsule declares no Evidence binding but contains an Evidence hash";
            return false;
        }
    } else if ((header.evidenceBinding.status == "signed-valid" ||
                header.evidenceBinding.status == "internally-valid-unsigned") &&
               !isLowerHexSha256(header.evidenceBinding.sha256)) {
        error = "Proof Capsule Evidence binding hash/status is malformed";
        return false;
    } else if (header.evidenceBinding.status != "signed-valid" &&
               header.evidenceBinding.status != "internally-valid-unsigned") {
        error = "Proof Capsule contains an unsupported Evidence binding status";
        return false;
    }
    return true;
}

bool parsePrincipalEpochBindingRecord(const std::string& line,
                                      const ParsedHeader& header,
                                      PrincipalEpochBinding& binding,
                                      std::string& error) {
    std::string record;
    std::string status;
    std::string epochState;
    std::string condition;
    std::string bootId;
    std::string witness;
    std::string interpretation;
    std::string reason;
    int pid = -1;
    std::uint64_t startTicks = 0U;
    std::uint64_t claimFirst = 0U;
    std::uint64_t claimLast = 0U;
    std::uint64_t epochId = 0U;
    std::uint64_t revision = 0U;
    std::uint64_t checkpointSequence = 0U;
    std::uint64_t observerStartSequence = 0U;
    if (!extractString(line, "record", record) || record != "principal-provenance-epoch" ||
        !extractString(line, "binding", status) ||
        !extractInteger(line, "pid", pid) ||
        !extractInteger(line, "start_time_ticks", startTicks) ||
        !extractInteger(line, "claim_first_sequence", claimFirst) ||
        !extractInteger(line, "claim_last_sequence", claimLast) ||
        !extractInteger(line, "epoch_id", epochId) ||
        !extractInteger(line, "revision", revision) ||
        !extractInteger(line, "checkpoint_sequence", checkpointSequence) ||
        !extractInteger(line, "observer_start_sequence", observerStartSequence) ||
        !extractString(line, "epoch_state", epochState) ||
        !extractString(line, "provenance_condition", condition) ||
        !extractString(line, "boot_id", bootId) ||
        !extractString(line, "witness", witness) ||
        !extractString(line, "interpretation", interpretation) ||
        !extractString(line, "reason", reason) || reason.empty()) {
        error = "Proof Capsule contains a malformed principal provenance-epoch binding record";
        return false;
    }
    if (pid != header.pid || startTicks != header.startTimeTicks ||
        claimFirst != header.firstSequence || claimLast != header.lastSequence ||
        witness != kExecutionProvenanceEpochRelationCheckpointWitness ||
        interpretation != "exact_epoch_binding_not_authorization_or_complete_process_history") {
        error = "Proof Capsule provenance-epoch binding does not match the claim identity/range or witness contract";
        return false;
    }
    if (status == "bound") {
        if (epochId == 0U || revision == 0U || checkpointSequence < header.lastSequence ||
            observerStartSequence == 0U || observerStartSequence > header.firstSequence ||
            bootId.empty() ||
            (epochState != "bound" && epochState != "degraded") ||
            (condition != "coherent" && condition != "divergent")) {
            error = "Proof Capsule declares an invalid exact provenance-epoch binding";
            return false;
        }
    } else if (status == "unavailable") {
        if (epochId != 0U || revision != 0U) {
            error = "Proof Capsule unavailable provenance-epoch binding must not carry an exact epoch ID";
            return false;
        }
    } else {
        error = "Proof Capsule contains an unsupported provenance-epoch binding status";
        return false;
    }
    binding.status = status;
    binding.pid = pid;
    binding.startTimeTicks = startTicks;
    binding.epochId = epochId;
    binding.revision = revision;
    binding.checkpointSequence = checkpointSequence;
    binding.observerStartSequence = observerStartSequence;
    binding.epochState = epochState;
    binding.provenanceCondition = condition;
    binding.bootId = bootId;
    binding.witness = witness;
    binding.reason = reason;
    return true;
}

bool verifyStructure(const std::vector<std::string>& lines, const ParsedHeader& header,
                     PrincipalEpochBinding* epochBinding, std::string& error) {
    std::set<std::string> dependencies;
    std::set<std::string> edges;
    std::size_t claimNodes = 0U;
    std::size_t evidenceRecords = 0U;
    std::size_t sensorEpochRecords = 0U;
    std::size_t trustFactRecords = 0U;
    std::size_t principalEpochRecords = 0U;
    for (std::size_t index = 1U; index + 1U < lines.size(); ++index) {
        std::string record;
        if (!extractString(lines[index], "record", record)) {
            error = "Proof Capsule record is missing its record type";
            return false;
        }
        if (record == "claim-node") {
            ++claimNodes;
            std::string id;
            std::string state;
            if (!extractString(lines[index], "id", id) || id != "claim" ||
                !extractString(lines[index], "state", state) || state != header.result) {
                error = "Proof Capsule claim node does not match the header result";
                return false;
            }
        } else if (record == "dependency") {
            std::string id;
            std::string state;
            std::uint64_t first = 0U;
            std::uint64_t last = 0U;
            if (!extractString(lines[index], "id", id) || id.empty() ||
                !extractString(lines[index], "state", state) ||
                (state != "satisfied" && state != "blocked" && state != "contradicted") ||
                !extractInteger(lines[index], "first_sequence", first) ||
                !extractInteger(lines[index], "last_sequence", last) || first > last) {
                error = "Proof Capsule contains a malformed dependency node";
                return false;
            }
            if (!dependencies.insert(id).second || dependencies.size() > kMaximumCapsuleDependencies) {
                error = "Proof Capsule contains duplicate or too many dependency nodes";
                return false;
            }
        } else if (record == "edge") {
            std::string from;
            std::string to;
            if (!extractString(lines[index], "from", from) || from != "claim" ||
                !extractString(lines[index], "to", to) || to.empty()) {
                error = "Proof Capsule contains a malformed dependency edge";
                return false;
            }
            if (!edges.insert(to).second) {
                error = "Proof Capsule contains duplicate dependency edges";
                return false;
            }
        } else if (record == "dependency-evidence" || record == "contradicting-evidence") {
            if (++evidenceRecords > kMaximumCapsuleEvidence) {
                error = "Proof Capsule contains too many evidence references";
                return false;
            }
            std::uint64_t sequence = 0U;
            if (!extractInteger(lines[index], "sequence", sequence) ||
                sequence < header.firstSequence || sequence > header.lastSequence) {
                error = "Proof Capsule contains an out-of-range evidence sequence";
                return false;
            }
        } else if (record == "principal-provenance-epoch") {
            if (header.schemaVersion < 3U) {
                error = "historical Proof Capsule schema contains unsupported principal provenance-epoch context";
                return false;
            }
            PrincipalEpochBinding parsedBinding;
            if (!parsePrincipalEpochBindingRecord(lines[index], header, parsedBinding, error)) {
                return false;
            }
            if (++principalEpochRecords > 1U) {
                error = "Proof Capsule contains duplicate principal provenance-epoch binding records";
                return false;
            }
            if (epochBinding != nullptr) *epochBinding = std::move(parsedBinding);
        } else if (record == "sensor-epoch") {
            if (header.schemaVersion < 2U) {
                error = "Proof Capsule v1 contains unsupported Trust Posture context";
                return false;
            }
            std::string id;
            std::uint64_t sequence = 0U;
            if (!extractString(lines[index], "id", id) || id.empty() ||
                !extractInteger(lines[index], "sequence", sequence) || sequence == 0U) {
                error = "Proof Capsule contains a malformed Sensor Epoch record";
                return false;
            }
            ++sensorEpochRecords;
        } else if (record == "trust-fact") {
            if (header.schemaVersion < 2U) {
                error = "Proof Capsule v1 contains unsupported Trust Posture facts";
                return false;
            }
            std::string id;
            std::string state;
            if (!extractString(lines[index], "id", id) || id.empty() ||
                !extractString(lines[index], "state", state) ||
                (state != "observed" && state != "degraded" &&
                 state != "unavailable" && state != "unknown")) {
                error = "Proof Capsule contains a malformed Trust Posture fact";
                return false;
            }
            ++trustFactRecords;
        } else if (record == "collector-epoch") {
            if (header.schemaVersion < 2U) {
                error = "Proof Capsule v1 contains unsupported collector epoch context";
                return false;
            }
            std::string session;
            std::uint64_t sequence = 0U;
            if (!extractString(lines[index], "session_id", session) || session.empty() ||
                !extractInteger(lines[index], "first_sequence", sequence) || sequence == 0U) {
                error = "Proof Capsule contains a malformed collector epoch";
                return false;
            }
        } else if (record == "archive-segment" || record == "coverage" ||
                   record == "calibration" || record == "blocker" || record == "note") {
            continue;
        } else {
            error = "Proof Capsule contains an unsupported record type: " + record;
            return false;
        }
    }
    if (claimNodes != 1U || dependencies.empty() || dependencies != edges) {
        error = "Proof Capsule dependency graph is incomplete or disconnected";
        return false;
    }
    if (header.schemaVersion >= 2U && (sensorEpochRecords == 0U || trustFactRecords == 0U)) {
        error = "Proof Capsule v2+ is missing Sensor Epoch or Trust Posture context";
        return false;
    }
    if (header.schemaVersion >= 3U && principalEpochRecords != 1U) {
        error = "Proof Capsule v3 is missing the required principal provenance-epoch binding record";
        return false;
    }
    if (header.schemaVersion < 3U && principalEpochRecords != 0U) {
        error = "historical Proof Capsule contains unsupported principal provenance-epoch binding context";
        return false;
    }
    return true;
}

bool canonicalCapsuleForArchive(const std::string& archiveDirectory,
                                const NoNetworkClaim& claim,
                                const std::string& evidenceIndexPath,
                                const std::string& evidencePublicKeyPath,
                                const EvidenceBinding* preservedBinding,
                                const std::string* preservedProducer,
                                std::uint32_t schemaVersion,
                                const CoverageLimits& limits,
                                std::string& capsuleBytes,
                                std::string& payloadHash,
                                ProvableAnswer& answer,
                                EvidenceBinding& evidenceBinding,
                                std::string& error) {
    answer = proveNoNetworkActivity(archiveDirectory, claim, limits);
    if (!answer.valid) {
        error = answer.blockers.empty() ? "Provable Answer could not be evaluated"
                                        : answer.blockers.front();
        return false;
    }
    SourceCommitment source;
    if (!collectSourceCommitment(archiveDirectory, source, error)) return false;
    if (!evidenceIndexPath.empty()) {
        if (!buildEvidenceBinding(evidenceIndexPath, evidencePublicKeyPath, evidenceBinding, error)) return false;
        if (preservedBinding && (evidenceBinding.sha256 != preservedBinding->sha256 ||
                                evidenceBinding.status != preservedBinding->status)) {
            error = "supplied Evidence index does not match the Proof Capsule binding";
            return false;
        }
    } else if (preservedBinding) {
        evidenceBinding = *preservedBinding;
    } else {
        evidenceBinding = EvidenceBinding{};
    }
    const std::string producer = preservedProducer ? *preservedProducer : std::string(kVersion);
    TrustPostureReport trustPosture;
    const TrustPostureReport* trustPosturePointer = nullptr;
    if (schemaVersion >= 2U) {
        trustPosture = buildTrustPostureReport(archiveDirectory, limits);
        if (!trustPosture.valid) {
            error = trustPosture.errors.empty() ? "Trust Posture replay failed" : trustPosture.errors.front();
            return false;
        }
        trustPosturePointer = &trustPosture;
    }
    PrincipalEpochBinding epochBinding;
    const PrincipalEpochBinding* epochBindingPointer = nullptr;
    if (schemaVersion >= 3U) {
        if (!derivePrincipalEpochBinding(archiveDirectory, claim, source, limits,
                                         epochBinding, error)) return false;
        epochBindingPointer = &epochBinding;
    }
    const auto lines = canonicalPayloadLines(answer, claim, source, evidenceBinding, producer,
                                             schemaVersion, trustPosturePointer, epochBindingPointer);
    if (lines.size() + 1U > kMaximumCapsuleLines) {
        error = "Proof Capsule exceeds the bounded record count";
        return false;
    }
    const std::string payload = payloadBytes(lines);
    if (payload.size() > kMaximumCapsuleBytes - 256U) {
        error = "Proof Capsule exceeds the bounded file size";
        return false;
    }
    payloadHash = evidenceSha256(payload);
    if (!isLowerHexSha256(payloadHash)) {
        error = "could not hash Proof Capsule payload";
        return false;
    }
    capsuleBytes = payload + "{\"record\":\"trailer\",\"payload_sha256\":\"" +
                   payloadHash + "\"}\n";
    return true;
}

} // namespace

ProofCapsuleWriteResult writeNoNetworkProofCapsule(const std::string& archiveDirectory,
                                                   const NoNetworkClaim& claim,
                                                   const std::string& outputPath,
                                                   bool force,
                                                   const std::string& evidenceIndexPath,
                                                   const std::string& evidencePublicKeyPath,
                                                   const CoverageLimits& limits) {
    ProofCapsuleWriteResult result;
    if (outputPath.empty()) {
        result.error = "Proof Capsule output path is empty";
        return result;
    }
    std::string bytes;
    ProvableAnswer answer;
    EvidenceBinding evidenceBinding;
    if (!canonicalCapsuleForArchive(archiveDirectory, claim, evidenceIndexPath,
                                    evidencePublicKeyPath, nullptr, nullptr, kProofCapsuleSchemaVersion,
                                    limits, bytes,
                                    result.payloadSha256, answer, evidenceBinding, result.error)) return result;
    if (!writePrivateFile(outputPath, bytes, force, result.error)) return result;
    result.ok = true;
    result.path = outputPath;
    return result;
}

bool verifyProofCapsule(const std::string& capsulePath,
                        const std::string& archiveDirectory,
                        ProofCapsuleVerificationResult& result,
                        const std::string& evidenceIndexPath,
                        const std::string& evidencePublicKeyPath,
                        const CoverageLimits& limits) {
    result = ProofCapsuleVerificationResult{};
    std::vector<std::string> lines;
    std::string bytes;
    if (!readCapsule(capsulePath, lines, bytes, result.error)) return false;

    ParsedHeader header;
    if (!parseHeader(lines.front(), header, result.error)) return false;
    result.schemaVersion = header.schemaVersion;
    result.trustContextPresent = header.schemaVersion >= 2U;
    result.provenanceEpochContextPresent = header.schemaVersion >= 3U;
    result.evidenceBindingPresent = header.evidenceBinding.status != "none";
    std::string trailerRecord;
    std::string trailerHash;
    if (!extractString(lines.back(), "record", trailerRecord) || trailerRecord != "trailer" ||
        !extractString(lines.back(), "payload_sha256", trailerHash) ||
        !isLowerHexSha256(trailerHash)) {
        result.error = "Proof Capsule trailer is malformed";
        return false;
    }
    const std::size_t trailerBytes = lines.back().size() + 1U;
    if (bytes.size() <= trailerBytes) {
        result.error = "Proof Capsule payload is empty";
        return false;
    }
    const std::string payload = bytes.substr(0U, bytes.size() - trailerBytes);
    const std::string computed = evidenceSha256(payload);
    if (computed != trailerHash) {
        result.error = "Proof Capsule payload SHA-256 does not match the trailer";
        return false;
    }
    PrincipalEpochBinding parsedEpochBinding;
    if (!verifyStructure(lines, header,
                         header.schemaVersion >= 3U ? &parsedEpochBinding : nullptr,
                         result.error)) return false;
    if (header.schemaVersion >= 3U) {
        result.provenanceEpochBound = parsedEpochBinding.status == "bound";
        result.provenanceEpochId = parsedEpochBinding.epochId;
        result.provenanceEpochRevision = parsedEpochBinding.revision;
        result.provenanceEpochCheckpointSequence = parsedEpochBinding.checkpointSequence;
        result.provenanceEpochObserverStartSequence = parsedEpochBinding.observerStartSequence;
        result.provenanceEpochState = parsedEpochBinding.epochState;
        result.provenanceCondition = parsedEpochBinding.provenanceCondition;
        result.provenanceEpochBindingReason = parsedEpochBinding.reason;
    }

    result.valid = true;
    result.result = header.result;
    result.payloadSha256 = trailerHash;
    result.summary = "UNSIGNED/INTERNALLY VALID PROOF CAPSULE; payload is self-consistent but unauthenticated and source archive was not replayed";

    if (!evidenceIndexPath.empty()) {
        EvidenceBinding supplied;
        std::string bindingError;
        if (!buildEvidenceBinding(evidenceIndexPath, evidencePublicKeyPath, supplied, bindingError) ||
            supplied.sha256 != header.evidenceBinding.sha256 ||
            supplied.status != header.evidenceBinding.status) {
            result.error = bindingError.empty()
                ? "supplied Evidence index does not match the Proof Capsule binding"
                : bindingError;
            result.valid = false;
            return false;
        }
        result.evidenceBindingVerified = true;
        result.summary = "INTERNALLY VALID PROOF CAPSULE; bound Evidence index reverified but source archive was not replayed";
    }

    if (!archiveDirectory.empty()) {
        NoNetworkClaim claim;
        claim.pid = header.pid;
        claim.startTimeTicks = header.startTimeTicks;
        claim.firstSequence = header.firstSequence;
        claim.lastSequence = header.lastSequence;
        std::string expectedBytes;
        std::string expectedHash;
        ProvableAnswer answer;
        std::string error;
        EvidenceBinding replayBinding;
        if (!canonicalCapsuleForArchive(archiveDirectory, claim, evidenceIndexPath,
                                        evidencePublicKeyPath, &header.evidenceBinding,
                                        &header.producer, header.schemaVersion, limits, expectedBytes, expectedHash,
                                        answer, replayBinding, error)) {
            result.error = "source replay failed: " + error;
            result.valid = false;
            return false;
        }
        if (expectedBytes != bytes || expectedHash != trailerHash ||
            std::string(provableAnswerStatusName(answer.status)) != header.result) {
            result.error = "Proof Capsule does not match a fresh bounded replay of the supplied archive";
            result.valid = false;
            return false;
        }
        result.sourceReplayVerified = true;
        result.evidenceBindingVerified = result.evidenceBindingVerified ||
            (result.evidenceBindingPresent && !evidenceIndexPath.empty());
        if (result.evidenceBindingVerified) {
            result.summary = "SOURCE-REPLAY-VERIFIED PROOF CAPSULE; dependency graph, claim result, and Evidence index binding reproduce exactly";
        } else if (result.evidenceBindingPresent) {
            result.summary = "SOURCE-REPLAY-VERIFIED PROOF CAPSULE; Evidence index binding is present but was not independently reverified";
        } else {
            result.summary = "SOURCE-REPLAY-VERIFIED PROOF CAPSULE; dependency graph and claim result reproduce exactly";
        }
    }
    return true;
}

} // namespace rescue
