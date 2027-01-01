#include "rescue/bounded_negative_claim.hpp"

#include <cstdlib>
#include <iostream>
#include <string>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(1);
    }
}
}

int main() {
    using namespace rescue;

    BoundedNegativeClaimInput clean;
    clean.claimId = "persistence-current-window";
    clean.claimClass = "persistence";
    clean.claim = "no persistence-sensitive change observed";
    clean.windowStartUnixMs = 1000;
    clean.windowEndUnixMs = 2000;
    clean.facets = {
        {"coverage", true, BoundedNegativeClaimFacetState::Satisfied, "complete"},
        {"challenge", true, BoundedNegativeClaimFacetState::Satisfied, "F PASS"},
        {"loss", true, BoundedNegativeClaimFacetState::Satisfied, "zero overflow"},
        {"integrity", false, BoundedNegativeClaimFacetState::NotApplicable, "not required in v1"}
    };
    const auto cleanEnvelope = evaluateBoundedNegativeClaim(clean);
    require(cleanEnvelope.negativeClaimAdmissible, "clean prerequisites should admit bounded absence");
    require(cleanEnvelope.disposition == BoundedNegativeClaimDisposition::AdmissibleAbsence,
            "clean prerequisites disposition mismatch");

    BoundedNegativeClaimInput challengeFailed = clean;
    challengeFailed.facets[1].state = BoundedNegativeClaimFacetState::Failed;
    challengeFailed.facets[1].reason = "F challenge missed";
    const auto failedEnvelope = evaluateBoundedNegativeClaim(challengeFailed);
    require(!failedEnvelope.negativeClaimAdmissible, "failed challenge must suspend absence");
    require(failedEnvelope.disposition == BoundedNegativeClaimDisposition::Suspended,
            "failed challenge must suspend");

    BoundedNegativeClaimInput evidence = clean;
    evidence.positiveEvidenceCount = 2U;
    evidence.facets[0].state = BoundedNegativeClaimFacetState::Failed;
    const auto evidenceEnvelope = evaluateBoundedNegativeClaim(evidence);
    require(evidenceEnvelope.disposition == BoundedNegativeClaimDisposition::EvidencePresent,
            "positive evidence must outrank prerequisite suspension");
    require(!evidenceEnvelope.negativeClaimAdmissible,
            "positive evidence cannot produce a negative claim");

    BoundedNegativeClaimInput contextualFailure = clean;
    contextualFailure.facets[3].state = BoundedNegativeClaimFacetState::Indeterminate;
    const auto contextualEnvelope = evaluateBoundedNegativeClaim(contextualFailure);
    require(contextualEnvelope.negativeClaimAdmissible,
            "non-required contextual facet must not block claim");

    BoundedNegativeClaimInput unsupported = clean;
    unsupported.facets[0].state = BoundedNegativeClaimFacetState::Unsupported;
    const auto unsupportedEnvelope = evaluateBoundedNegativeClaim(unsupported);
    require(unsupportedEnvelope.disposition == BoundedNegativeClaimDisposition::Suspended,
            "unsupported required facet must suspend claim");

    require(std::string(kBoundedNegativeClaimEnvelopeModel) ==
                "bounded-negative-claim-envelope-v1",
            "bounded negative claim model drifted");
    require(std::string(kBoundedNegativeClaimInterpretation) ==
                "bounded-absence-evidence-not-host-cleanliness",
            "bounded negative claim interpretation drifted");

    std::cout << "Bounded Negative Claim Envelope tests passed.\n";
    return 0;
}
