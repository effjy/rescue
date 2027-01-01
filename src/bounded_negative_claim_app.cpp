#include "rescue/app.hpp"

#include "rescue/observation_health.hpp"

#include <algorithm>
#include <chrono>
#include <sstream>

namespace rescue {
namespace {

std::int64_t unixMillisecondsNow() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
}

std::uint64_t deltaFromBase(std::uint64_t current, std::uint64_t base) {
    return current >= base ? current - base : current;
}

BoundedNegativeClaimFacet challengeFacet(
    const std::map<std::string, CoverageChallengeCompletion>& results,
    const std::string& templateName,
    const std::string& friendlyName) {
    const auto found = results.find(templateName);
    if (found == results.end()) {
        return {"challenge", true, BoundedNegativeClaimFacetState::Indeterminate,
                "no completed " + friendlyName + " challenge exists in this claim window"};
    }
    const auto& completion = found->second;
    const bool success = completion.status == "success" ||
                         completion.status == "success-with-cleanup-issue";
    if (success) {
        return {"challenge", true, BoundedNegativeClaimFacetState::Satisfied,
                friendlyName + " challenge " + completion.challengeId + "=" + completion.status};
    }
    return {"challenge", true, BoundedNegativeClaimFacetState::Failed,
            friendlyName + " challenge " + completion.challengeId + "=" + completion.status};
}

std::string facetSummary(const BoundedNegativeClaimEnvelope& envelope) {
    std::ostringstream output;
    for (const auto& facet : envelope.facets) {
        if (output.tellp() > 0) output << ',';
        output << facet.id << '=' << boundedNegativeClaimFacetStateName(facet.state);
        if (!facet.required) output << "(context)";
    }
    return output.str();
}

} // namespace

void RescueApp::resetBoundedNegativeClaimWindow() {
    boundedNegativeWindowStartedUnixMs_ = unixMillisecondsNow();
    boundedNegativePersistenceEvidenceActivations_ = 0U;
    boundedNegativePersistenceCoherencePositiveBase_ = persistenceCoherencePositiveTransitions_;
    boundedNegativeMemoryPositiveBase_ = executableMemoryProvenancePositiveTransitions_;
    boundedNegativeSocketPositiveBase_ = socketOwnershipPositiveTransitions_;
    boundedNegativeProcessLossBase_ = processEventLossTotal(processEventHealth_, processEventCursorLost_);
    boundedNegativeNetworkLossBase_ = networkEventLossTotal(networkEventHealth_, networkEventCursorLost_);
    boundedNegativePersistenceOverflowBase_ = lastWatcherHealth_.queueOverflows;
    lastCoverageChallengeResults_.clear();
    boundedNegativeClaims_.clear();
    boundedNegativeClaimSignatures_.clear();
}

std::vector<BoundedNegativeClaimEnvelope> RescueApp::buildBoundedNegativeClaimEnvelopes(
    std::int64_t nowUnixMs) const {
    std::vector<BoundedNegativeClaimEnvelope> result;
    result.reserve(3U);

    const auto windowFacet = [this]() -> BoundedNegativeClaimFacet {
        if (calibrating_ || boundedNegativeWindowStartedUnixMs_ <= 0) {
            return {"window", true, BoundedNegativeClaimFacetState::Indeterminate,
                    "post-calibration bounded claim window is not established"};
        }
        return {"window", true, BoundedNegativeClaimFacetState::Satisfied,
                "post-calibration bounded claim window established"};
    };

    const std::uint64_t processLoss = deltaFromBase(
        processEventLossTotal(processEventHealth_, processEventCursorLost_),
        boundedNegativeProcessLossBase_);
    const std::uint64_t networkLoss = deltaFromBase(
        networkEventLossTotal(networkEventHealth_, networkEventCursorLost_),
        boundedNegativeNetworkLossBase_);
    const std::uint64_t persistenceOverflows = deltaFromBase(
        lastWatcherHealth_.queueOverflows, boundedNegativePersistenceOverflowBase_);

    BoundedNegativeClaimInput persistence;
    persistence.claimId = "persistence-change-absence-v1";
    persistence.claimClass = "persistence";
    persistence.claim = "no persistence-sensitive change or positive systemd persistence seam observed within the bounded post-calibration window";
    persistence.windowStartUnixMs = boundedNegativeWindowStartedUnixMs_;
    persistence.windowEndUnixMs = nowUnixMs;
    persistence.positiveEvidenceCount = boundedNegativePersistenceEvidenceActivations_ +
        deltaFromBase(persistenceCoherencePositiveTransitions_,
                      boundedNegativePersistenceCoherencePositiveBase_) +
        persistenceCoherence_.positiveSeams;
    persistence.facets.push_back(windowFacet());
    persistence.facets.push_back({
        "coverage", true,
        persistenceSurfaceCoverage_.negativeClaimComplete
            ? BoundedNegativeClaimFacetState::Satisfied
            : BoundedNegativeClaimFacetState::Failed,
        "inventory_complete=" + std::string(persistenceSurfaceCoverage_.inventoryCoverageComplete ? "true" : "false") +
        ";watcher_complete=" + std::string(persistenceSurfaceCoverage_.watcherCoverageComplete ? "true" : "false")});
    persistence.facets.push_back(challengeFacet(lastCoverageChallengeResults_,
                                                "tmpfs-file-lifecycle-v1", "F/filesystem"));
    persistence.facets.push_back({
        "loss", true,
        persistenceOverflows == 0U ? BoundedNegativeClaimFacetState::Satisfied
                                   : BoundedNegativeClaimFacetState::Failed,
        "inotify_queue_overflows_in_window=" + std::to_string(persistenceOverflows)});
    const bool persistenceReconciliationHealthy =
        persistenceCoherence_.positiveSeams == 0U && persistenceCoherence_.indeterminate == 0U &&
        persistenceCoherence_.boundedOmitted == 0U && persistenceCoherence_.precedenceVisibilityComplete;
    persistence.facets.push_back({
        "reconciliation", false,
        persistenceReconciliationHealthy ? BoundedNegativeClaimFacetState::Satisfied
                                         : BoundedNegativeClaimFacetState::Indeterminate,
        "context only in v1; writer_identity_trusted=false; positive_seams=" +
        std::to_string(persistenceCoherence_.positiveSeams) + ";indeterminate=" +
        std::to_string(persistenceCoherence_.indeterminate)});
    persistence.facets.push_back({
        "integrity", false, BoundedNegativeClaimFacetState::NotApplicable,
        "no additional integrity-plane prerequisite is defined for the v1 persistence absence claim"});
    result.push_back(evaluateBoundedNegativeClaim(persistence));

    const bool memoryCoverageComplete = memoryMaps_.available && !memoryMaps_.truncated &&
        memoryMaps_.unreadableProcesses == 0U && memoryMaps_.skippedProcesses == 0U &&
        memoryMaps_.malformedLines == 0U && memoryMaps_.oversizedLines == 0U &&
        memoryMaps_.recordsTruncated == 0U && memoryMaps_.processesTruncated == 0U &&
        executableMemoryProvenance_.memoryCoverageComplete &&
        executableMemoryProvenance_.boundedOmitted == 0U;
    BoundedNegativeClaimInput memory;
    memory.claimId = "executable-memory-principal-divergence-absence-v1";
    memory.claimClass = "executable-memory";
    memory.claim = "no executable-memory principal-divergence relation observed within retained evaluated mappings in the bounded post-calibration window";
    memory.windowStartUnixMs = boundedNegativeWindowStartedUnixMs_;
    memory.windowEndUnixMs = nowUnixMs;
    memory.positiveEvidenceCount = deltaFromBase(executableMemoryProvenancePositiveTransitions_,
                                                 boundedNegativeMemoryPositiveBase_) +
                                   executableMemoryProvenance_.principalDivergence;
    memory.facets.push_back(windowFacet());
    memory.facets.push_back({
        "coverage", true,
        memoryCoverageComplete ? BoundedNegativeClaimFacetState::Satisfied
                               : BoundedNegativeClaimFacetState::Failed,
        "maps_available=" + std::string(memoryMaps_.available ? "true" : "false") +
        ";maps_truncated=" + std::string(memoryMaps_.truncated ? "true" : "false") +
        ";unreadable=" + std::to_string(memoryMaps_.unreadableProcesses) +
        ";provenance_coverage_complete=" +
        std::string(executableMemoryProvenance_.memoryCoverageComplete ? "true" : "false")});
    memory.facets.push_back({
        "challenge", false, BoundedNegativeClaimFacetState::NotApplicable,
        "RESCUE has no executable-memory-specific active challenge template in v1"});
    const bool processEventLive = processEventHealth_.available && processEventHealth_.subscribed;
    memory.facets.push_back({
        "loss", true,
        !processEventLive ? BoundedNegativeClaimFacetState::Unsupported
                          : (processLoss == 0U ? BoundedNegativeClaimFacetState::Satisfied
                                              : BoundedNegativeClaimFacetState::Failed),
        "process_event_live=" + std::string(processEventLive ? "true" : "false") +
        ";process_event_loss_in_window=" + std::to_string(processLoss)});
    const bool memoryReconciliationHealthy = executableMemoryProvenance_.indeterminate == 0U &&
        executableMemoryProvenance_.boundedOmitted == 0U &&
        executableMemoryProvenance_.principalDivergence == 0U;
    memory.facets.push_back({
        "reconciliation", true,
        memoryReconciliationHealthy ? BoundedNegativeClaimFacetState::Satisfied
                                    : BoundedNegativeClaimFacetState::Indeterminate,
        "principal_divergence=" + std::to_string(executableMemoryProvenance_.principalDivergence) +
        ";indeterminate=" + std::to_string(executableMemoryProvenance_.indeterminate) +
        ";bounded_omitted=" + std::to_string(executableMemoryProvenance_.boundedOmitted)});
    memory.facets.push_back({
        "integrity", false, BoundedNegativeClaimFacetState::NotApplicable,
        "executable identity is already consumed by the provenance relation; no separate v1 integrity facet"});
    result.push_back(evaluateBoundedNegativeClaim(memory));

    const bool socketCoverageComplete = stableSocketObjects_.coverageComplete &&
        stableSocketObjects_.boundedOmitted == 0U &&
        stableSocketObjects_.diagBoundedOmitted == 0U && socketOwnership_.boundedOmitted == 0U;
    BoundedNegativeClaimInput socket;
    socket.claimId = "socket-ownership-identity-conflict-absence-v1";
    socket.claimClass = "socket-ownership";
    socket.claim = "no socket ownership identity-conflict observed among retained socket relations in the bounded post-calibration window";
    socket.windowStartUnixMs = boundedNegativeWindowStartedUnixMs_;
    socket.windowEndUnixMs = nowUnixMs;
    socket.positiveEvidenceCount = deltaFromBase(socketOwnershipPositiveTransitions_,
                                                 boundedNegativeSocketPositiveBase_) +
                                   socketOwnership_.identityConflict;
    socket.facets.push_back(windowFacet());
    socket.facets.push_back({
        "coverage", true,
        socketCoverageComplete ? BoundedNegativeClaimFacetState::Satisfied
                               : BoundedNegativeClaimFacetState::Failed,
        "socket_object_coverage_complete=" +
        std::string(stableSocketObjects_.coverageComplete ? "true" : "false") +
        ";object_bounded_omitted=" + std::to_string(stableSocketObjects_.boundedOmitted) +
        ";ownership_bounded_omitted=" + std::to_string(socketOwnership_.boundedOmitted)});
    socket.facets.push_back(challengeFacet(lastCoverageChallengeResults_,
                                           "process-loopback-udp-v1", "K/process-network"));
    const bool networkEventLive = networkEventHealth_.available && networkEventHealth_.subscribed;
    socket.facets.push_back({
        "loss", true,
        (!processEventLive || !networkEventLive) ? BoundedNegativeClaimFacetState::Unsupported
            : ((processLoss == 0U && networkLoss == 0U)
                   ? BoundedNegativeClaimFacetState::Satisfied
                   : BoundedNegativeClaimFacetState::Failed),
        "process_event_live=" + std::string(processEventLive ? "true" : "false") +
        ";network_event_live=" + std::string(networkEventLive ? "true" : "false") +
        ";process_event_loss_in_window=" + std::to_string(processLoss) +
        ";network_event_loss_in_window=" + std::to_string(networkLoss)});
    const bool ownershipReconciliationHealthy = socketOwnership_.unattributed == 0U &&
        socketOwnership_.identityConflict == 0U && socketOwnership_.indeterminate == 0U &&
        socketOwnership_.boundedOmitted == 0U;
    socket.facets.push_back({
        "reconciliation", true,
        ownershipReconciliationHealthy ? BoundedNegativeClaimFacetState::Satisfied
                                       : BoundedNegativeClaimFacetState::Indeterminate,
        "unattributed=" + std::to_string(socketOwnership_.unattributed) +
        ";identity_conflict=" + std::to_string(socketOwnership_.identityConflict) +
        ";indeterminate=" + std::to_string(socketOwnership_.indeterminate)});
    socket.facets.push_back({
        "integrity", false, BoundedNegativeClaimFacetState::NotApplicable,
        "no additional integrity-plane prerequisite is defined for the v1 socket-ownership absence claim"});
    result.push_back(evaluateBoundedNegativeClaim(socket));

    return result;
}

void RescueApp::updateBoundedNegativeClaims(bool emitTransitions) {
    const auto nowUnixMs = unixMillisecondsNow();
    const auto current = buildBoundedNegativeClaimEnvelopes(nowUnixMs);
    std::map<std::string, std::string> currentSignatures;

    for (const auto& envelope : current) {
        const std::string signature = boundedNegativeClaimEnvelopeSignature(envelope);
        currentSignatures.emplace(envelope.claimId, signature);
        const auto previous = boundedNegativeClaimSignatures_.find(envelope.claimId);
        if (!emitTransitions || calibrating_ ||
            (previous != boundedNegativeClaimSignatures_.end() && previous->second == signature)) {
            continue;
        }

        ObservationContext context;
        context.attributes.emplace("bounded_negative_claim_schema",
            std::to_string(kBoundedNegativeClaimEnvelopeSchemaVersion));
        context.attributes.emplace("bounded_negative_claim_model", kBoundedNegativeClaimEnvelopeModel);
        context.attributes.emplace("claim_id", envelope.claimId);
        context.attributes.emplace("claim_class", envelope.claimClass);
        context.attributes.emplace("claim_disposition",
            boundedNegativeClaimDispositionName(envelope.disposition));
        context.attributes.emplace("negative_claim_admissible",
            envelope.negativeClaimAdmissible ? "true" : "false");
        context.attributes.emplace("positive_evidence_count",
            std::to_string(envelope.positiveEvidenceCount));
        context.attributes.emplace("positive_evidence_count_interpretation",
            kBoundedNegativeClaimPositiveEvidenceCountInterpretation);
        context.attributes.emplace("window_start_unix_ms",
            std::to_string(envelope.windowStartUnixMs));
        context.attributes.emplace("window_end_unix_ms",
            std::to_string(envelope.windowEndUnixMs));
        context.attributes.emplace("facet_summary", facetSummary(envelope));
        context.attributes.emplace("bounded_absence_interpretation", envelope.interpretation);
        context.attributes.emplace("host_cleanliness_probability", "not_claimed");
        context.attributes.emplace("entity_suspicion_from_observation_degradation", "none");
        for (const auto& facet : envelope.facets) {
            context.attributes.emplace("facet_" + facet.id + "_required",
                                       facet.required ? "true" : "false");
            context.attributes.emplace("facet_" + facet.id + "_state",
                                       boundedNegativeClaimFacetStateName(facet.state));
            context.attributes.emplace("facet_" + facet.id + "_reason", facet.reason);
        }

        const Severity severity = envelope.disposition == BoundedNegativeClaimDisposition::Suspended
            ? Severity::Low : Severity::Info;
        addObservation(severity, "bounded-negative-claim",
            "Bounded negative claim " + envelope.claimId + " -> " +
                boundedNegativeClaimDispositionName(envelope.disposition) + ": " + envelope.reason,
            std::move(context));
        ++boundedNegativeClaimTransitions_;
    }

    boundedNegativeClaims_ = current;
    boundedNegativeClaimSignatures_ = std::move(currentSignatures);
}

} // namespace rescue
