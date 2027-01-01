#include "rescue/assessment_validity.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {

void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "assessment-validity test failed: " << message << '\n';
        std::exit(1);
    }
}

rescue::AssessmentValidityFacet facet(std::string id, bool satisfied) {
    return {std::move(id), true, satisfied, satisfied ? "ok" : "missing"};
}

} // namespace

int main() {
    using namespace rescue;

    AssessmentValidityInput calibrating;
    calibrating.assessmentWindowEstablished = false;
    calibrating.facets.push_back(facet("trusted-baseline", true));
    const auto inadmissible = evaluateAssessmentValidity(calibrating);
    require(inadmissible.state == AssessmentValidityState::Inadmissible,
            "calibration must be INADMISSIBLE");
    require(!inadmissible.lowTriageScoreAdmissibleAsCleanHostEvidence,
            "no state may claim that a low score proves host cleanliness");

    AssessmentValidityInput healthy;
    healthy.assessmentWindowEstablished = true;
    healthy.facets.push_back(facet("trusted-baseline", true));
    healthy.facets.push_back(facet("privileged-observation-path", true));
    healthy.facets.push_back(facet("event-continuity", true));
    healthy.facets.push_back(facet("evidence-continuity", true));
    healthy.facets.push_back(facet("selected-core-coverage", true));
    const auto validated = evaluateAssessmentValidity(healthy);
    require(validated.state == AssessmentValidityState::Validated,
            "all required prerequisites must produce VALIDATED");
    require(validated.reason.find("host cleanliness remains not claimed") != std::string::npos,
            "VALIDATED must preserve the host-cleanliness nonclaim");

    healthy.facets[0].satisfied = false;
    healthy.facets[2].satisfied = false;
    const auto degraded = evaluateAssessmentValidity(healthy);
    require(degraded.state == AssessmentValidityState::Degraded,
            "missing required prerequisites must produce DEGRADED");
    require(degraded.reason.find("trusted-baseline") != std::string::npos,
            "degraded reason must name the baseline gate");
    require(degraded.reason.find("event-continuity") != std::string::npos,
            "degraded reason must name the continuity gate");
    require(!degraded.lowTriageScoreAdmissibleAsCleanHostEvidence,
            "DEGRADED must not reinterpret the triage score as host cleanliness");

    AssessmentValidityInput contextual;
    contextual.assessmentWindowEstablished = true;
    contextual.facets.push_back({"context-only", false, false, "not a gate"});
    const auto contextualValidated = evaluateAssessmentValidity(contextual);
    require(contextualValidated.state == AssessmentValidityState::Validated,
            "failed context-only facets must not degrade the assessment");

    require(std::string(assessmentValidityStateName(AssessmentValidityState::Validated)) == "VALIDATED",
            "validated state name drifted");
    require(std::string(assessmentValidityStateName(AssessmentValidityState::Degraded)) == "DEGRADED",
            "degraded state name drifted");
    require(std::string(assessmentValidityStateName(AssessmentValidityState::Inadmissible)) == "INADMISSIBLE",
            "inadmissible state name drifted");

    std::cout << "Assessment Validity v1 tests passed.\n";
    return 0;
}
