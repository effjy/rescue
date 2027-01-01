#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kAssessmentValiditySchemaVersion = 1U;
inline constexpr const char* kAssessmentValidityModel = "assessment-validity-v1";
inline constexpr const char* kAssessmentValidityInterpretation =
    "triage-assessment-prerequisites-not-host-cleanliness";

enum class AssessmentValidityState {
    Validated,
    Degraded,
    Inadmissible
};

const char* assessmentValidityStateName(AssessmentValidityState state);

struct AssessmentValidityFacet {
    std::string id;
    bool required{true};
    bool satisfied{false};
    std::string reason;
};

struct AssessmentValidityInput {
    bool assessmentWindowEstablished{false};
    std::vector<AssessmentValidityFacet> facets;
};

struct AssessmentValidity {
    std::uint32_t schemaVersion{kAssessmentValiditySchemaVersion};
    std::string model{kAssessmentValidityModel};
    std::string interpretation{kAssessmentValidityInterpretation};
    AssessmentValidityState state{AssessmentValidityState::Inadmissible};
    bool lowTriageScoreAdmissibleAsCleanHostEvidence{false};
    std::string reason;
    std::vector<AssessmentValidityFacet> facets;
};

AssessmentValidity evaluateAssessmentValidity(const AssessmentValidityInput& input);

} // namespace rescue
