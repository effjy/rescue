#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kBoundedNegativeClaimEnvelopeSchemaVersion = 1U;
inline constexpr const char* kBoundedNegativeClaimEnvelopeModel =
    "bounded-negative-claim-envelope-v1";
inline constexpr const char* kBoundedNegativeClaimInterpretation =
    "bounded-absence-evidence-not-host-cleanliness";
inline constexpr const char* kBoundedNegativeClaimPositiveEvidenceCountInterpretation =
    "transition-events-plus-current-positive-relations-not-unique-entities";

enum class BoundedNegativeClaimFacetState {
    Satisfied,
    Failed,
    NotApplicable,
    Unsupported,
    Indeterminate
};

const char* boundedNegativeClaimFacetStateName(BoundedNegativeClaimFacetState state);

enum class BoundedNegativeClaimDisposition {
    AdmissibleAbsence,
    EvidencePresent,
    Suspended
};

const char* boundedNegativeClaimDispositionName(BoundedNegativeClaimDisposition disposition);

struct BoundedNegativeClaimFacet {
    std::string id;
    bool required{true};
    BoundedNegativeClaimFacetState state{BoundedNegativeClaimFacetState::Indeterminate};
    std::string reason;
};

struct BoundedNegativeClaimInput {
    std::string claimId;
    std::string claimClass;
    std::string claim;
    std::int64_t windowStartUnixMs{0};
    std::int64_t windowEndUnixMs{0};
    std::uint64_t positiveEvidenceCount{0U};
    std::vector<BoundedNegativeClaimFacet> facets;
};

struct BoundedNegativeClaimEnvelope {
    std::uint32_t schemaVersion{kBoundedNegativeClaimEnvelopeSchemaVersion};
    std::string model{kBoundedNegativeClaimEnvelopeModel};
    std::string interpretation{kBoundedNegativeClaimInterpretation};
    std::string claimId;
    std::string claimClass;
    std::string claim;
    std::int64_t windowStartUnixMs{0};
    std::int64_t windowEndUnixMs{0};
    std::uint64_t positiveEvidenceCount{0U};
    bool negativeClaimAdmissible{false};
    BoundedNegativeClaimDisposition disposition{BoundedNegativeClaimDisposition::Suspended};
    std::string reason;
    std::vector<BoundedNegativeClaimFacet> facets;
};

BoundedNegativeClaimEnvelope evaluateBoundedNegativeClaim(
    const BoundedNegativeClaimInput& input);
std::string boundedNegativeClaimEnvelopeSignature(
    const BoundedNegativeClaimEnvelope& envelope);

} // namespace rescue
