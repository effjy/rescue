#pragma once

#include "rescue/types.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kEvidenceSchemaVersion = 3U;
inline constexpr std::uint32_t kMinimumEvidenceSchemaVersion = 1U;
inline constexpr std::uint32_t kEvidenceIndexSchemaVersion = 1U;
inline constexpr std::size_t kReportEvidenceSegmentRecords = 50000U;

struct EvidenceVerificationLimits {
    std::uint64_t maximumFileBytes{512U * 1024U * 1024U};
    std::size_t maximumLineBytes{2U * 1024U * 1024U};
    std::uint64_t maximumRecords{250000U};
};

struct EvidenceRecord {
    std::uint64_t sequence{0};
    std::string previousHash;
    std::string recordHash;
    std::string observationJson;
};

struct EvidenceBundleMetadata {
    std::string host;
    std::string rescueVersion;
    std::string baselineUuid;
    std::string reportPath;
    std::string reportSha256;
    std::string collectorSessionId;
    std::int64_t collectorStartedUnixMs{0};
    std::uint64_t collectorRestartCount{0};
    std::int64_t createdUnixMs{0};
};

struct EvidenceWriteResult {
    bool ok{false};
    bool signedCheckpoint{false};
    std::string evidencePath;
    std::string keyId;
    std::string finalHash;
    std::string checkpointHash;
    std::uint64_t segmentIndex{0};
    std::string error;
};

struct EvidenceVerificationInfo {
    std::uint32_t schemaVersion{0};
    std::uint64_t segmentIndex{0};
    std::string previousCheckpointHash;
    std::string checkpointHash;
    std::string chainAnchorHash;
    std::string finalHash;
    std::uint64_t firstSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t recordCount{0};
    std::uint64_t droppedRecords{0};
    bool signedCheckpoint{false};
    std::string host;
    std::string rescueVersion;
    std::string baselineUuid;
    std::string reportPath;
    std::string reportSha256;
    std::string collectorSessionId;
    std::int64_t collectorStartedUnixMs{0};
    std::uint64_t collectorRestartCount{0};
};


struct EvidenceIndexSegment {
    std::uint64_t index{0};
    std::string fileName;
    std::string sha256;
    std::uint64_t firstSequence{0};
    std::uint64_t lastSequence{0};
    std::uint64_t recordCount{0};
    std::string chainAnchorHash;
    std::string finalHash;
    std::string previousCheckpointHash;
    std::string checkpointHash;
    bool signedCheckpoint{false};
};

struct EvidenceIndexWriteResult {
    bool ok{false};
    bool signedIndex{false};
    std::string indexPath;
    std::string keyId;
    std::string indexPayloadHash;
    std::string finalCheckpointHash;
    std::uint64_t segmentCount{0};
    std::uint64_t recordCount{0};
    std::uint64_t omittedRecords{0};
    std::uint64_t firstSequence{0};
    std::uint64_t lastSequence{0};
    std::vector<std::string> segmentPaths;
    std::string error;
};

class EvidenceChain {
public:
    explicit EvidenceChain(std::size_t maximumRecords = 50000U);

    void append(const Observation& observation);
    std::size_t size() const { return records_.size(); }
    std::uint64_t droppedRecords() const { return droppedRecords_; }
    std::uint64_t segmentIndex() const { return segmentIndex_; }
    const std::string& previousCheckpointHash() const { return previousCheckpointHash_; }
    const std::vector<EvidenceRecord>& records() const { return records_; }

    EvidenceWriteResult writeBundle(const std::string& path,
                                    const EvidenceBundleMetadata& metadata,
                                    const std::string& privateKeyPath) const;
    bool rotateAfterCheckpoint(const EvidenceWriteResult& result);

private:
    std::size_t maximumRecords_{1U};
    std::uint64_t droppedRecords_{0};
    std::uint64_t segmentIndex_{0};
    std::string anchorHash_ = std::string(64U, '0');
    std::string previousHash_ = std::string(64U, '0');
    std::string previousCheckpointHash_ = std::string(64U, '0');
    std::vector<EvidenceRecord> records_;
};

bool verifyEvidenceBundle(const std::string& path, const std::string& publicKeyPath,
                          std::string& summary, std::string& error,
                          const std::string& reportOverridePath = {},
                          bool verifyReport = true,
                          EvidenceVerificationInfo* information = nullptr,
                          EvidenceVerificationLimits limits = {});
bool verifyEvidenceBundleChain(const std::vector<std::string>& paths,
                               const std::string& publicKeyPath,
                               std::string& summary, std::string& error,
                               EvidenceVerificationLimits limits = {});
std::string evidenceSha256(const std::string& data);
std::string evidenceFileSha256(const std::string& path);

EvidenceIndexWriteResult writeEvidenceIndexFromArchive(
    const std::string& sessionDirectory,
    const std::vector<std::string>& archiveSegmentFileNames,
    const std::string& indexPath,
    const EvidenceBundleMetadata& metadata,
    const std::string& privateKeyPath,
    std::size_t maximumRecordsPerSegment = kReportEvidenceSegmentRecords);

bool verifyEvidenceIndex(const std::string& indexPath,
                         const std::string& publicKeyPath,
                         std::string& summary, std::string& error,
                         const std::string& reportOverridePath = {},
                         bool verifyReport = true);

} // namespace rescue
