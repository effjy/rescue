#include "rescue/bounded_negative_claim.hpp"

#include <sstream>

namespace rescue {

const char* boundedNegativeClaimFacetStateName(BoundedNegativeClaimFacetState state) {
    switch (state) {
        case BoundedNegativeClaimFacetState::Satisfied: return "satisfied";
        case BoundedNegativeClaimFacetState::Failed: return "failed";
        case BoundedNegativeClaimFacetState::NotApplicable: return "not-applicable";
        case BoundedNegativeClaimFacetState::Unsupported: return "unsupported";
        case BoundedNegativeClaimFacetState::Indeterminate: return "indeterminate";
    }
    return "indeterminate";
}

const char* boundedNegativeClaimDispositionName(BoundedNegativeClaimDisposition disposition) {
    switch (disposition) {
        case BoundedNegativeClaimDisposition::AdmissibleAbsence: return "admissible-absence";
        case BoundedNegativeClaimDisposition::EvidencePresent: return "evidence-present";
        case BoundedNegativeClaimDisposition::Suspended: return "suspended";
    }
    return "suspended";
}

BoundedNegativeClaimEnvelope evaluateBoundedNegativeClaim(
    const BoundedNegativeClaimInput& input) {
    BoundedNegativeClaimEnvelope envelope;
    envelope.claimId = input.claimId;
    envelope.claimClass = input.claimClass;
    envelope.claim = input.claim;
    envelope.windowStartUnixMs = input.windowStartUnixMs;
    envelope.windowEndUnixMs = input.windowEndUnixMs;
    envelope.positiveEvidenceCount = input.positiveEvidenceCount;
    envelope.facets = input.facets;

    if (input.positiveEvidenceCount != 0U) {
        envelope.disposition = BoundedNegativeClaimDisposition::EvidencePresent;
        envelope.reason = "positive evidence exists in the bounded claim window; no negative claim is made";
        return envelope;
    }

    std::vector<std::string> blockers;
    for (const auto& facet : input.facets) {
        if (!facet.required) continue;
        if (facet.state == BoundedNegativeClaimFacetState::Satisfied) continue;
        const std::string state = boundedNegativeClaimFacetStateName(facet.state);
        blockers.push_back(facet.id + "=" + state +
                           (facet.reason.empty() ? std::string() : " (" + facet.reason + ")"));
    }

    if (!blockers.empty()) {
        envelope.disposition = BoundedNegativeClaimDisposition::Suspended;
        std::ostringstream reason;
        reason << "negative claim suspended because required prerequisite";
        if (blockers.size() != 1U) reason << 's';
        reason << " are not satisfied: ";
        for (std::size_t index = 0U; index < blockers.size(); ++index) {
            if (index != 0U) reason << "; ";
            reason << blockers[index];
        }
        envelope.reason = reason.str();
        return envelope;
    }

    envelope.negativeClaimAdmissible = true;
    envelope.disposition = BoundedNegativeClaimDisposition::AdmissibleAbsence;
    envelope.reason = "no positive evidence observed within the bounded window and all required prerequisites are satisfied";
    return envelope;
}

std::string boundedNegativeClaimEnvelopeSignature(
    const BoundedNegativeClaimEnvelope& envelope) {
    std::ostringstream output;
    output << envelope.claimId << '|'
           << boundedNegativeClaimDispositionName(envelope.disposition) << '|'
           << (envelope.negativeClaimAdmissible ? "1" : "0");
    for (const auto& facet : envelope.facets) {
        output << '|' << facet.id << ':' << (facet.required ? "required" : "context")
               << ':' << boundedNegativeClaimFacetStateName(facet.state);
    }
    return output.str();
}

} // namespace rescue
