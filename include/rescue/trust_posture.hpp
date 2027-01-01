#pragma once

#include "rescue/archive_verify.hpp"
#include "rescue/coverage.hpp"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace rescue {

enum class TrustFactState {
    Observed,
    Degraded,
    Unavailable,
    Unknown
};

const char* trustFactStateName(TrustFactState state);

struct TrustFact {
    std::string id;
    TrustFactState state{TrustFactState::Unknown};
    std::string value;
    std::string source;
    std::string detail;
};

struct SensorEpochPoint {
    std::string id;
    std::uint64_t sequence{0U};
    std::string detail;
};

struct CollectorEpoch {
    std::string sessionId;
    std::uint64_t firstSequence{0U};
    std::int64_t startedUnixMs{0};
    std::string state;
};

struct TrustPostureLiveContext {
    std::string collectorSocketPath;
    std::string collectorRuntimeMode;
    bool collectorPeerVerified{false};
    int collectorPeerUid{-1};
    std::string collectorSessionId;
    std::int64_t collectorStartedUnixMs{0};
};

struct TrustPostureReport {
    bool valid{false};
    ArchiveVerificationResult archive;
    bool recordedSnapshot{false};
    std::string bootId;
    std::vector<TrustFact> facts;
    std::vector<SensorEpochPoint> sensorEpochs;
    std::vector<CollectorEpoch> collectorEpochs;
    std::vector<std::string> errors;
    std::vector<std::string> notes;
};

std::map<std::string, std::string> collectLiveTrustPostureAttributes(
    const TrustPostureLiveContext& context);

TrustPostureReport buildTrustPostureReport(
    const std::string& archiveDirectory,
    const CoverageLimits& limits = CoverageLimits{});

} // namespace rescue
