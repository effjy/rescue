#pragma once

#include "rescue/coverage.hpp"

#include <cstdint>
#include <string>

namespace rescue {

inline constexpr std::uint32_t kProofCapsuleSchemaVersionV1 = 1U;
inline constexpr std::uint32_t kProofCapsuleSchemaVersionV2 = 2U;
inline constexpr std::uint32_t kProofCapsuleSchemaVersion = 3U;

struct ProofCapsuleWriteResult {
    bool ok{false};
    std::string path;
    std::string payloadSha256;
    std::string error;
};

struct ProofCapsuleVerificationResult {
    bool valid{false};
    std::uint32_t schemaVersion{0U};
    bool trustContextPresent{false};
    bool sourceReplayVerified{false};
    bool evidenceBindingPresent{false};
    bool evidenceBindingVerified{false};
    bool provenanceEpochContextPresent{false};
    bool provenanceEpochBound{false};
    std::uint64_t provenanceEpochId{0U};
    std::uint64_t provenanceEpochRevision{0U};
    std::uint64_t provenanceEpochCheckpointSequence{0U};
    std::uint64_t provenanceEpochObserverStartSequence{0U};
    std::string provenanceEpochState;
    std::string provenanceCondition;
    std::string provenanceEpochBindingReason;
    std::string result;
    std::string payloadSha256;
    std::string summary;
    std::string error;
};

ProofCapsuleWriteResult writeNoNetworkProofCapsule(
    const std::string& archiveDirectory,
    const NoNetworkClaim& claim,
    const std::string& outputPath,
    bool force = false,
    const std::string& evidenceIndexPath = {},
    const std::string& evidencePublicKeyPath = {},
    const CoverageLimits& limits = CoverageLimits{});

bool verifyProofCapsule(
    const std::string& capsulePath,
    const std::string& archiveDirectory,
    ProofCapsuleVerificationResult& result,
    const std::string& evidenceIndexPath = {},
    const std::string& evidencePublicKeyPath = {},
    const CoverageLimits& limits = CoverageLimits{});

} // namespace rescue
