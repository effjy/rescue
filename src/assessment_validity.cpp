#include "rescue/assessment_validity.hpp"

#include <sstream>

namespace rescue {

const char* assessmentValidityStateName(AssessmentValidityState state) {
    switch (state) {
        case AssessmentValidityState::Validated: return "VALIDATED";
        case AssessmentValidityState::Degraded: return "DEGRADED";
        case AssessmentValidityState::Inadmissible: return "INADMISSIBLE";
    }
    return "INADMISSIBLE";
}

AssessmentValidity evaluateAssessmentValidity(const AssessmentValidityInput& input) {
    AssessmentValidity result;
    result.facets = input.facets;

    // RESCUE never turns a low numeric score into a host-cleanliness claim. The
    // validity state only says whether the v1 prerequisites for interpreting the
    // triage assessment are present.
    result.lowTriageScoreAdmissibleAsCleanHostEvidence = false;

    if (!input.assessmentWindowEstablished) {
        result.state = AssessmentValidityState::Inadmissible;
        result.reason = "assessment window is not established; calibration is still active";
        return result;
    }

    std::ostringstream failed;
    bool first = true;
    for (const auto& facet : input.facets) {
        if (!facet.required || facet.satisfied) continue;
        if (!first) failed << ',';
        first = false;
        failed << facet.id;
    }

    if (first) {
        result.state = AssessmentValidityState::Validated;
        result.reason =
            "all Assessment Validity v1 prerequisites are satisfied; host cleanliness remains not claimed";
    } else {
        result.state = AssessmentValidityState::Degraded;
        result.reason =
            "required assessment prerequisites are not satisfied: " + failed.str() +
            "; low/clean-looking triage scores must not be interpreted as clean-host evidence";
    }
    return result;
}

} // namespace rescue
