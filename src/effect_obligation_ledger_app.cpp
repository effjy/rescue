#include "rescue/app.hpp"

#include "rescue/executable_identity.hpp"
#include "rescue/observation_health.hpp"

#include <algorithm>
#include <chrono>
#include <sstream>
#include <tuple>

namespace rescue {
namespace {

constexpr std::int64_t kProcessLifecycleGraceMs = 0;
constexpr std::int64_t kNetworkSocketGraceMs = 5000;
constexpr std::int64_t kUnexpectedListenerGraceMs = 5000;
constexpr std::int64_t kPersistenceChangeGraceMs = 30000;
constexpr std::int64_t kExecutableMemoryGraceMs = 5000;

std::int64_t effectUnixMillisecondsNow() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        WallClock::now().time_since_epoch()).count();
}

std::string exactPrincipalLabel(int pid, std::uint64_t startTimeTicks,
                                const ExecutionProvenanceEpochSnapshot& epochs) {
    std::ostringstream output;
    output << "pid=" << pid << ";start=" << startTimeTicks;
    const auto found = epochs.relations.find(executableIdentityKey(pid, startTimeTicks));
    if (found != epochs.relations.end()) {
        output << ";epoch=" << found->second.epochId
               << ";epoch_state=" << executionProvenanceEpochStateName(found->second.candidate.state);
    } else {
        output << ";epoch=unavailable";
    }
    return output.str();
}

EffectObligationFacet boundedAbsenceContext(
    const std::vector<BoundedNegativeClaimEnvelope>& claims,
    const std::string& claimId) {
    for (const auto& claim : claims) {
        if (claim.claimId != claimId) continue;
        return {"bounded-absence-context", false,
                claim.disposition == BoundedNegativeClaimDisposition::AdmissibleAbsence
                    ? EffectObligationFacetState::Satisfied
                    : (claim.disposition == BoundedNegativeClaimDisposition::EvidencePresent
                        ? EffectObligationFacetState::Failed
                        : EffectObligationFacetState::Indeterminate),
                "claim=" + claim.claimId + ";disposition=" +
                    boundedNegativeClaimDispositionName(claim.disposition) +
                    ";negative_claim_admissible=" +
                    (claim.negativeClaimAdmissible ? std::string("true") : "false")};
    }
    return {"bounded-absence-context", false, EffectObligationFacetState::Indeterminate,
            "matching bounded-negative-claim envelope is unavailable"};
}

EffectObligationFacet epochFacet(int pid, std::uint64_t startTimeTicks,
                                 const ExecutionProvenanceEpochSnapshot& epochs) {
    const auto found = epochs.relations.find(executableIdentityKey(pid, startTimeTicks));
    if (found == epochs.relations.end()) {
        return {"execution-provenance-epoch", false, EffectObligationFacetState::Indeterminate,
                "no current execution-provenance epoch is retained for this exact PID/start identity"};
    }
    const auto& record = found->second;
    const auto state = record.candidate.state;
    return {"execution-provenance-epoch", false,
            state == ExecutionProvenanceEpochState::Bound
                ? EffectObligationFacetState::Satisfied
                : EffectObligationFacetState::Indeterminate,
            "epoch_id=" + std::to_string(record.epochId) +
                ";revision=" + std::to_string(record.revision) +
                ";state=" + executionProvenanceEpochStateName(state) +
                ";authorization_interpretation=" + record.candidate.authorizationInterpretation};
}

std::string socketPrincipalLabel(const SocketOwnershipRelation& relation,
                                 const ExecutionProvenanceEpochSnapshot& epochs) {
    if (relation.owners.empty()) return "unattributed";
    std::ostringstream output;
    for (std::size_t index = 0U; index < relation.owners.size(); ++index) {
        if (index != 0U) output << ',';
        output << exactPrincipalLabel(relation.owners[index].pid,
                                      relation.owners[index].startTimeTicks, epochs);
    }
    return output.str();
}

EffectDebtClass processDebtClass(const ProcessReconciliationIssue& issue) {
    if (issue.kind == "pid-reuse") return EffectDebtClass::Sticky;
    return EffectDebtClass::Soft;
}

} // namespace

void RescueApp::resetEffectObligationLedger() {
    effectObligations_.clear();
    effectObligationSignatures_.clear();
    effectObligationTransitions_ = 0U;
    effectObligationDebtTransitions_ = 0U;
    effectObligationResolutionTransitions_ = 0U;
    effectObligationOmitted_ = 0U;
}

void RescueApp::updateEffectObligationLedger(bool emitTransitions) {
    if (calibrating_) return;
    const std::int64_t nowUnixMs = effectUnixMillisecondsNow();
    std::map<std::string, EffectObligationInput> inputs;

    const auto firstObservedFor = [this, nowUnixMs](const std::string& obligationId) {
        const auto previous = effectObligations_.find(obligationId);
        return previous == effectObligations_.end() || previous->second.firstObservedUnixMs <= 0
            ? nowUnixMs : previous->second.firstObservedUnixMs;
    };
    const auto addInput = [&inputs](EffectObligationInput input) {
        inputs.emplace(input.obligationId, std::move(input));
    };

    // Process-lifecycle obligations are created only for active reconciler issues. The
    // reconciler already applies its configured bounded race allowance before an issue
    // becomes active, so v1 does not add a second timer here.
    const bool processHealthy = processEventStreamHealthy(processEventHealth_, processEventCursorLost_);
    for (const auto& issue : lastProcessReconciliation_.issues) {
        if (!issue.active) continue;
        const std::string identity = std::to_string(issue.process.pid) + ":" +
                                     std::to_string(issue.process.startTimeTicks);
        EffectObligationInput input;
        input.obligationId = "process-lifecycle|" + issue.kind + "|" + identity;
        input.domain = "process-lifecycle";
        input.effectClass = issue.kind;
        input.effectKey = identity;
        input.principal = exactPrincipalLabel(issue.process.pid, issue.process.startTimeTicks,
                                              executionProvenanceEpoch_);
        input.effect = "paired process event/state reconciliation issue: " + issue.reason;
        input.firstObservedUnixMs = firstObservedFor(input.obligationId);
        input.lastObservedUnixMs = nowUnixMs;
        input.graceDeadlineUnixMs = input.firstObservedUnixMs + kProcessLifecycleGraceMs;
        input.effectObserved = true;
        input.assessmentPossible = processHealthy && processReconciler_.seeded();
        input.explanationSatisfied = false;
        input.unresolvedDebtClass = processDebtClass(issue);
        input.facets.push_back({"process-event-stream", true,
            processHealthy ? EffectObligationFacetState::Satisfied
                           : EffectObligationFacetState::Failed,
            "available=" + std::string(processEventHealth_.available ? "true" : "false") +
            ";subscribed=" + (processEventHealth_.subscribed ? std::string("true") : "false") +
            ";cursor_loss=" + std::to_string(processEventCursorLost_)});
        input.facets.push_back({"paired-state-reconciliation", true,
            EffectObligationFacetState::Failed,
            "active issue kind=" + issue.kind + ";consecutive_scans=" +
                std::to_string(issue.consecutiveScans)});
        input.facets.push_back(epochFacet(issue.process.pid, issue.process.startTimeTicks,
                                         executionProvenanceEpoch_));
        addInput(std::move(input));
    }

    // Socket obligations deliberately reconcile only current object identity and exact
    // ownership. They do not claim network causality or policy authorization. Build a
    // bounded lookup once per ledger evaluation instead of scanning the whole socket
    // object set for every ownership relation.
    using SocketObjectLookupKey = std::tuple<std::string, std::uint64_t, std::string, std::string>;
    std::map<SocketObjectLookupKey, const SocketObjectRelation*> socketObjectsByIdentity;
    for (const auto& [objectKey, object] : stableSocketObjects_.relations) {
        (void)objectKey;
        socketObjectsByIdentity.emplace(
            SocketObjectLookupKey{object.protocol, object.inode, object.localEndpoint, object.remoteEndpoint},
            &object);
    }
    for (const auto& [key, relation] : socketOwnership_.relations) {
        EffectObligationInput input;
        input.obligationId = "network-socket|" + key;
        input.domain = relation.listening ? "network-listener" : "network-socket";
        input.effectClass = "socket-object-and-owner-identity";
        input.effectKey = key;
        input.principal = socketPrincipalLabel(relation, executionProvenanceEpoch_);
        input.effect = relation.protocol + " " + relation.localEndpoint + " -> " +
                       relation.remoteEndpoint + " state=" + relation.stateLabel;
        input.firstObservedUnixMs = firstObservedFor(input.obligationId);
        input.lastObservedUnixMs = nowUnixMs;
        input.graceDeadlineUnixMs = input.firstObservedUnixMs + kNetworkSocketGraceMs;
        input.effectObserved = true;
        const auto objectFound = socketObjectsByIdentity.find(
            SocketObjectLookupKey{relation.protocol, relation.inode, relation.localEndpoint, relation.remoteEndpoint});
        const SocketObjectRelation* object = objectFound == socketObjectsByIdentity.end()
            ? nullptr : objectFound->second;
        const bool objectBound = object && object->state == SocketObjectIdentityState::Bound;
        const bool ownershipCoherent = relation.state == SocketOwnershipState::Coherent;
        const bool ownershipEvaluable = relation.state != SocketOwnershipState::Indeterminate;
        input.assessmentPossible = relation.state == SocketOwnershipState::IdentityConflict ||
            (ownershipEvaluable && objectBound);
        input.explanationSatisfied = ownershipCoherent && objectBound;
        input.unresolvedDebtClass = relation.state == SocketOwnershipState::IdentityConflict
            ? EffectDebtClass::Sticky : EffectDebtClass::Soft;
        input.facets.push_back({"socket-object-identity", true,
            objectBound ? EffectObligationFacetState::Satisfied
                        : (object ? EffectObligationFacetState::Indeterminate
                                  : EffectObligationFacetState::Unsupported),
            object ? ("state=" + std::string(socketObjectIdentityStateName(object->state)) +
                      ";reason=" + object->reason)
                   : "no matching stable socket-object relation was retained"});
        input.facets.push_back({"socket-ownership", true,
            ownershipCoherent ? EffectObligationFacetState::Satisfied
                : (relation.state == SocketOwnershipState::IdentityConflict ||
                   relation.state == SocketOwnershipState::Unattributed
                    ? EffectObligationFacetState::Failed
                    : EffectObligationFacetState::Indeterminate),
            "state=" + std::string(socketOwnershipStateName(relation.state)) +
                ";reason=" + relation.reason +
                ";interpretation=" + relation.interpretation});
        if (!relation.owners.empty()) {
            input.facets.push_back(epochFacet(relation.owners.front().pid,
                                             relation.owners.front().startTimeTicks,
                                             executionProvenanceEpoch_));
        } else {
            input.facets.push_back({"execution-provenance-epoch", false,
                EffectObligationFacetState::Indeterminate,
                "socket has no exact current owner from which to bind an execution epoch"});
        }
        input.facets.push_back(boundedAbsenceContext(
            boundedNegativeClaims_, "socket-ownership-identity-conflict-absence-v1"));
        addInput(std::move(input));
    }

    // 0.7.7: an unexpected TCP listener is a distinct explanation obligation from
    // ordinary socket identity/ownership reconciliation. Existing RESCUE baseline
    // findings are the source of truth for unexpectedness. Stable socket identity and
    // exact ownership can explain what object/principal is present, but they do not
    // convert an outside-baseline listener into authorized or benign activity. The
    // baseline-expectation facet therefore remains failed while the finding is active.
    // This is observer-only and consumes no new collector fields or privileges.
    std::map<std::string, const SocketOwnershipRelation*> listenerOwnershipByEndpoint;
    for (const auto& [key, relation] : socketOwnership_.relations) {
        (void)key;
        if (!relation.listening) continue;
        listenerOwnershipByEndpoint.emplace(relation.protocol + " " + relation.localEndpoint,
                                            &relation);
    }
    for (const auto& [findingKey, finding] : findings_) {
        if (!finding.active || findingKey.rfind("listener:", 0U) != 0U) continue;
        const std::string listener = findingKey.substr(std::string("listener:").size());
        EffectObligationInput input;
        input.obligationId = "unexpected-listener|" + listener;
        input.domain = "network-listener";
        input.effectClass = kUnexpectedListenerEffectClass;
        input.effectKey = findingKey;
        input.effect = finding.message;
        input.firstObservedUnixMs = firstObservedFor(input.obligationId);
        input.lastObservedUnixMs = nowUnixMs;
        input.graceDeadlineUnixMs = input.firstObservedUnixMs + kUnexpectedListenerGraceMs;
        input.effectObserved = true;
        input.explanationSatisfied = false;
        input.unresolvedDebtClass = EffectDebtClass::Soft;
        input.facets.push_back({"listener-baseline-expectation", true,
            EffectObligationFacetState::Failed,
            "listener=" + listener +
                ";baseline_member=false;source=approved-runtime-baseline;"
                "interpretation=" + std::string(kUnexpectedListenerInterpretation)});
        input.facets.push_back({"listener-finding-source", false,
            EffectObligationFacetState::Satisfied,
            "finding_key=" + findingKey +
                ";current=true;authorization=not_claimed;benignity=not_claimed"});

        const auto ownershipFound = listenerOwnershipByEndpoint.find(listener);
        const SocketOwnershipRelation* ownership = ownershipFound == listenerOwnershipByEndpoint.end()
            ? nullptr : ownershipFound->second;
        const SocketObjectRelation* object = nullptr;
        bool ownershipCoherent = false;
        bool ownershipEvaluable = false;
        bool objectBound = false;
        if (ownership) {
            input.principal = socketPrincipalLabel(*ownership, executionProvenanceEpoch_);
            const auto objectFound = socketObjectsByIdentity.find(
                SocketObjectLookupKey{ownership->protocol, ownership->inode,
                                      ownership->localEndpoint, ownership->remoteEndpoint});
            object = objectFound == socketObjectsByIdentity.end() ? nullptr : objectFound->second;
            objectBound = object && object->state == SocketObjectIdentityState::Bound;
            ownershipCoherent = ownership->state == SocketOwnershipState::Coherent;
            ownershipEvaluable = ownership->state != SocketOwnershipState::Indeterminate;
            input.assessmentPossible = ownership->state == SocketOwnershipState::IdentityConflict ||
                (ownershipEvaluable && objectBound);
        } else {
            input.principal = "unattributed";
            input.assessmentPossible = false;
        }

        input.facets.push_back({"socket-object-identity", true,
            objectBound ? EffectObligationFacetState::Satisfied
                        : (object ? EffectObligationFacetState::Indeterminate
                                  : EffectObligationFacetState::Unsupported),
            object ? ("state=" + std::string(socketObjectIdentityStateName(object->state)) +
                      ";reason=" + object->reason)
                   : "no matching stable socket-object relation was retained for the unexpected listener"});
        input.facets.push_back({"socket-ownership", true,
            ownershipCoherent ? EffectObligationFacetState::Satisfied
                : (ownership && (ownership->state == SocketOwnershipState::IdentityConflict ||
                                 ownership->state == SocketOwnershipState::Unattributed)
                    ? EffectObligationFacetState::Failed
                    : EffectObligationFacetState::Indeterminate),
            ownership ? ("state=" + std::string(socketOwnershipStateName(ownership->state)) +
                         ";reason=" + ownership->reason +
                         ";interpretation=" + ownership->interpretation)
                      : "no current socket-ownership relation was retained for the unexpected listener"});
        if (ownership && !ownership->owners.empty()) {
            input.facets.push_back(epochFacet(ownership->owners.front().pid,
                                             ownership->owners.front().startTimeTicks,
                                             executionProvenanceEpoch_));
        } else {
            input.facets.push_back({"execution-provenance-epoch", false,
                EffectObligationFacetState::Indeterminate,
                "unexpected listener has no exact current owner from which to bind an execution epoch"});
        }
        input.facets.push_back(boundedAbsenceContext(
            boundedNegativeClaims_, "socket-ownership-identity-conflict-absence-v1"));
        addInput(std::move(input));
    }

    // 0.7.8: an already-detected kernel module outside the approved runtime baseline
    // becomes its own explanation obligation. The source finding is existing RESCUE
    // integrity evidence; this slice adds no module detector, collector field, loader
    // attribution claim, or enforcement authority. Module-load provenance is explicitly
    // unsupported, so a current outside-baseline module becomes sticky unexplainedness
    // debt. If the module later disappears, generic sticky-debt retention preserves the
    // unexplained historical kernel-state effect rather than laundering unload as benignity.
    for (const auto& [findingKey, finding] : findings_) {
        if (!finding.active || findingKey.rfind("module:", 0U) != 0U) continue;
        const std::string module = findingKey.substr(std::string("module:").size());
        const std::string obligationId = "unexpected-kernel-module|" + module;
        addInput(unexpectedKernelModuleObligationInput(
            module, findingKey, finding.message, firstObservedFor(obligationId), nowUnixMs));
    }

    // 0.7.9: selected HIGH-severity critical-file baseline drift becomes a separate
    // explanation obligation. The underlying file:<path> detector already exists.
    // v1 deliberately does not infer a writer from inotify timing, /proc proximity,
    // open descriptors, or any other correlation that would overclaim causality.
    for (const auto& [findingKey, finding] : findings_) {
        if (!finding.active || findingKey.rfind("file:", 0U) != 0U) continue;
        const std::string path = findingKey.substr(std::string("file:").size());
        if (!criticalFileIntegrityObligationPath(path)) continue;
        const std::string obligationId = "critical-file-integrity|" + path;
        addInput(criticalFileIntegrityObligationInput(
            path, findingKey, finding.message, firstObservedFor(obligationId), nowUnixMs));
    }

    // Suspicious executable-memory relations are effects worth explaining even when
    // their current principal binding is coherent. Coherence pays only the narrow
    // provenance obligation; it is not a benignity verdict or allocation-origin proof.
    for (const auto& [key, relation] : executableMemoryProvenance_.relations) {
        EffectObligationInput input;
        input.obligationId = "executable-memory|" + key;
        input.domain = "executable-memory";
        input.effectClass = "suspicious-executable-memory-principal-continuity";
        input.effectKey = key;
        input.principal = exactPrincipalLabel(relation.pid, relation.startTimeTicks,
                                              executionProvenanceEpoch_);
        input.effect = "suspicious executable mappings=" +
            std::to_string(relation.suspiciousMappings) + "; executable=" + relation.executable;
        input.firstObservedUnixMs = firstObservedFor(input.obligationId);
        input.lastObservedUnixMs = nowUnixMs;
        input.graceDeadlineUnixMs = input.firstObservedUnixMs + kExecutableMemoryGraceMs;
        input.effectObserved = true;
        input.assessmentPossible =
            relation.state != ExecutableMemoryProvenanceState::Indeterminate &&
            executableMemoryObservationComplete(executableMemoryProvenance_);
        input.explanationSatisfied = relation.state == ExecutableMemoryProvenanceState::Coherent;
        input.unresolvedDebtClass = relation.state == ExecutableMemoryProvenanceState::PrincipalDivergence
            ? EffectDebtClass::Sticky : EffectDebtClass::Soft;
        input.facets.push_back({"memory-provenance", true,
            relation.state == ExecutableMemoryProvenanceState::Coherent
                ? EffectObligationFacetState::Satisfied
                : (relation.state == ExecutableMemoryProvenanceState::PrincipalDivergence
                    ? EffectObligationFacetState::Failed
                    : EffectObligationFacetState::Indeterminate),
            "state=" + std::string(executableMemoryProvenanceStateName(relation.state)) +
                ";reason=" + relation.reason +
                ";interpretation=" + relation.interpretation});
        input.facets.push_back({"memory-coverage", true,
            executableMemoryProvenance_.memoryCoverageComplete
                ? EffectObligationFacetState::Satisfied
                : EffectObligationFacetState::Indeterminate,
            "memory_coverage_complete=" +
                std::string(executableMemoryProvenance_.memoryCoverageComplete ? "true" : "false") +
                ";bounded_omitted=" + std::to_string(executableMemoryProvenance_.boundedOmitted)});
        input.facets.push_back(epochFacet(relation.pid, relation.startTimeTicks,
                                         executionProvenanceEpoch_));
        input.facets.push_back(boundedAbsenceContext(
            boundedNegativeClaims_, "executable-memory-principal-divergence-absence-v1"));
        addInput(std::move(input));
    }

    // Durable persistence changes are explicit effect obligations. Writer identity is
    // intentionally not invented: current RESCUE witnesses do not yet establish causal
    // writer attribution, so an active durable change enters grace and then sticky debt
    // until the change is remediated or a future explicit attribution mechanism exists.
    for (const auto& [findingKey, finding] : findings_) {
        if (!finding.active || findingKey.rfind("persistence:", 0U) != 0U) continue;
        EffectObligationInput input;
        input.obligationId = "persistence-change|" + findingKey.substr(std::string("persistence:").size());
        input.domain = "persistence";
        input.effectClass = "durable-persistence-state-change";
        input.effectKey = findingKey;
        input.principal = "writer-unattributed";
        input.effect = finding.message;
        input.firstObservedUnixMs = firstObservedFor(input.obligationId);
        input.lastObservedUnixMs = nowUnixMs;
        input.graceDeadlineUnixMs = input.firstObservedUnixMs + kPersistenceChangeGraceMs;
        input.effectObserved = true;
        input.assessmentPossible = true;
        input.explanationSatisfied = false;
        input.unresolvedDebtClass = EffectDebtClass::Sticky;
        const auto context = findingContexts_.find(findingKey);
        std::string path = "unknown";
        std::string action = "unknown";
        if (context != findingContexts_.end()) {
            const auto pathValue = context->second.attributes.find("path");
            if (pathValue != context->second.attributes.end()) path = pathValue->second;
            const auto actionValue = context->second.attributes.find("action");
            if (actionValue != context->second.attributes.end()) action = actionValue->second;
        }
        input.facets.push_back({"durable-state-effect", true,
            EffectObligationFacetState::Satisfied,
            "path=" + path + ";action=" + action + ";finding_key=" + findingKey});
        input.facets.push_back({"writer-attribution", true,
            EffectObligationFacetState::Unsupported,
            "writer_identity_trusted=false; causal persistence writer attribution is not implemented"});
        input.facets.push_back({"persistence-inventory", false,
            persistenceSurfaceCoverage_.inventoryCoverageComplete
                ? EffectObligationFacetState::Satisfied
                : EffectObligationFacetState::Indeterminate,
            "inventory_coverage_complete=" +
                std::string(persistenceSurfaceCoverage_.inventoryCoverageComplete ? "true" : "false")});
        input.facets.push_back(boundedAbsenceContext(
            boundedNegativeClaims_, "persistence-change-absence-v1"));
        addInput(std::move(input));
    }

    // Current positive systemd persistence-coherence seams are separate sticky
    // explanation obligations. This still does not establish writer identity.
    for (const auto& [key, relation] : persistenceCoherence_.relations) {
        if (!persistenceCoherenceStateIsPositive(relation.state)) continue;
        EffectObligationInput input;
        input.obligationId = "persistence-coherence|" + key;
        input.domain = "persistence";
        input.effectClass = "runtime-persistence-coherence-seam";
        input.effectKey = key;
        input.principal = relation.pid > 0
            ? exactPrincipalLabel(relation.pid, relation.startTimeTicks, executionProvenanceEpoch_)
            : "no-running-principal";
        input.effect = relation.unitName + ": " + relation.reason;
        input.firstObservedUnixMs = firstObservedFor(input.obligationId);
        input.lastObservedUnixMs = nowUnixMs;
        input.graceDeadlineUnixMs = input.firstObservedUnixMs;
        input.effectObserved = true;
        input.assessmentPossible = true;
        input.explanationSatisfied = false;
        input.unresolvedDebtClass = EffectDebtClass::Sticky;
        input.facets.push_back({"persistence-coherence", true,
            EffectObligationFacetState::Failed,
            "state=" + std::string(persistenceCoherenceStateName(relation.state)) +
                ";reason=" + relation.reason +
                ";writer_identity_trusted=false;interpretation=" + relation.interpretation});
        input.facets.push_back(boundedAbsenceContext(
            boundedNegativeClaims_, "persistence-change-absence-v1"));
        addInput(std::move(input));
    }

    std::map<std::string, EffectObligationRecord> current;
    for (auto& [obligationId, input] : inputs) {
        (void)obligationId;
        current.emplace(input.obligationId, evaluateEffectObligation(input, nowUnixMs));
    }

    // Explicit source-level resolution may close debt. Merely losing the current
    // relation may not. This is the v1 monotonicity rule: sticky network/memory debt
    // survives process/socket disappearance; soft debt is retained unless its source
    // subsystem provides an explicit healthy resolution. Bounded absence is context,
    // never a debt eraser by itself.
    for (const auto& [obligationId, previous] : effectObligations_) {
        if (current.find(obligationId) != current.end()) continue;
        if (!previous.debtActive) continue;

        EffectObligationRecord retained = previous;
        retained.current = false;
        bool explicitlyResolved = false;
        if (previous.domain == "process-lifecycle" && processHealthy && processReconciler_.seeded()) {
            explicitlyResolved = true;
            retained.reason = "paired process event/state reconciler no longer reports the issue under a healthy event stream";
        } else if (previous.domain == "network-listener" &&
                   previous.effectClass == kUnexpectedListenerEffectClass) {
            const auto finding = findings_.find(previous.effectKey);
            if (finding != findings_.end() && !finding->second.active &&
                previous.debtClass == EffectDebtClass::Soft) {
                explicitlyResolved = true;
                retained.reason =
                    "unexpected listener source finding explicitly resolved because the listener is no longer current; "
                    "soft obligation closed without claiming prior benignity, authorization, or user intent";
            }
        } else if (previous.domain == "persistence" &&
                   previous.effectClass == "durable-persistence-state-change") {
            explicitlyResolved = true;
            retained.reason = "durable persistence baseline difference is no longer active; remediation/state restoration was observed";
        } else if (previous.domain == "persistence" &&
                   previous.effectClass == "runtime-persistence-coherence-seam") {
            const auto relation = persistenceCoherence_.relations.find(previous.effectKey);
            if (relation != persistenceCoherence_.relations.end() &&
                (relation->second.state == PersistenceCoherenceState::Coherent ||
                 relation->second.state == PersistenceCoherenceState::NoRunningTarget)) {
                explicitlyResolved = true;
                retained.reason = "persistence coherence source explicitly resolved the prior positive seam; current_state=" +
                    std::string(persistenceCoherenceStateName(relation->second.state));
            }
        }

        if (explicitlyResolved) {
            retained.state = EffectObligationState::Reconciled;
            retained.debtActive = false;
            retained.debtClass = EffectDebtClass::None;
            retained.lastObservedUnixMs = nowUnixMs;
        } else {
            retained.state = EffectObligationState::UnresolvedDebt;
            retained.debtActive = true;
            retained.reason = previous.debtClass == EffectDebtClass::Sticky
                ? "source relation is no longer current; sticky debt is retained until explicit explanation, remediation, or integrity re-establishment"
                : "source relation is no longer current; soft debt is retained because relation disappearance or bounded absence alone does not prove explanation";
        }
        current.emplace(obligationId, std::move(retained));
    }

    // Enforce the public ledger bound after retained debt has been merged so the
    // bound cannot be bypassed by historical obligations. Selection is deterministic
    // and debt-preserving by priority: sticky debt, soft debt, current non-reconciled
    // obligations, then reconciled rows. If even sticky debt exceeds the bound, the
    // excess is explicitly counted as bounded omission rather than silently growing
    // memory without limit.
    if (current.size() > kEffectObligationLedgerMaximumRecords) {
        std::vector<std::pair<std::string, EffectObligationRecord>> ranked;
        ranked.reserve(current.size());
        for (const auto& entry : current) ranked.push_back(entry);
        const auto priority = [](const EffectObligationRecord& record) {
            if (record.debtActive && record.debtClass == EffectDebtClass::Sticky) return 0;
            if (record.debtActive && record.debtClass == EffectDebtClass::Soft) return 1;
            if (record.current && record.state != EffectObligationState::Reconciled) return 2;
            if (record.current) return 3;
            return 4;
        };
        std::stable_sort(ranked.begin(), ranked.end(), [&](const auto& left, const auto& right) {
            const int leftPriority = priority(left.second);
            const int rightPriority = priority(right.second);
            if (leftPriority != rightPriority) return leftPriority < rightPriority;
            if (left.second.firstObservedUnixMs != right.second.firstObservedUnixMs) {
                return left.second.firstObservedUnixMs < right.second.firstObservedUnixMs;
            }
            return left.first < right.first;
        });
        const std::size_t omitted = ranked.size() - kEffectObligationLedgerMaximumRecords;
        std::map<std::string, EffectObligationRecord> bounded;
        for (std::size_t index = 0U; index < kEffectObligationLedgerMaximumRecords; ++index) {
            bounded.emplace(ranked[index].first, std::move(ranked[index].second));
        }
        effectObligationOmitted_ += omitted;
        current = std::move(bounded);
    }

    std::map<std::string, std::string> signatures;
    for (const auto& [obligationId, record] : current) {
        const std::string signature = effectObligationRecordSignature(record);
        signatures.emplace(obligationId, signature);
        const auto previousSignature = effectObligationSignatures_.find(obligationId);
        if (!emitTransitions ||
            (previousSignature != effectObligationSignatures_.end() && previousSignature->second == signature)) {
            continue;
        }

        ObservationContext context;
        context.attributes.emplace("effect_obligation_schema",
            std::to_string(kEffectObligationLedgerSchemaVersion));
        context.attributes.emplace("effect_obligation_model", kEffectObligationLedgerModel);
        context.attributes.emplace("obligation_id", record.obligationId);
        context.attributes.emplace("domain", record.domain);
        context.attributes.emplace("effect_class", record.effectClass);
        context.attributes.emplace("effect_key", record.effectKey);
        context.attributes.emplace("principal", record.principal);
        context.attributes.emplace("obligation_state", effectObligationStateName(record.state));
        context.attributes.emplace("debt_active", record.debtActive ? "true" : "false");
        context.attributes.emplace("debt_class", effectDebtClassName(record.debtClass));
        context.attributes.emplace("current", record.current ? "true" : "false");
        context.attributes.emplace("first_observed_unix_ms", std::to_string(record.firstObservedUnixMs));
        context.attributes.emplace("last_observed_unix_ms", std::to_string(record.lastObservedUnixMs));
        context.attributes.emplace("grace_deadline_unix_ms", std::to_string(record.graceDeadlineUnixMs));
        context.attributes.emplace("effect_debt_interpretation", record.interpretation);
        context.attributes.emplace("authorization_interpretation", record.authorizationInterpretation);
        context.attributes.emplace("malware_probability", "not_claimed");
        context.attributes.emplace("entity_guilt", "not_claimed");
        context.attributes.emplace("authorization_state", "not_implemented");
        context.attributes.emplace("automatic_enforcement", "none");
        for (const auto& facet : record.facets) {
            context.attributes.emplace("facet_" + facet.id + "_required",
                                       facet.required ? "true" : "false");
            context.attributes.emplace("facet_" + facet.id + "_state",
                                       effectObligationFacetStateName(facet.state));
            context.attributes.emplace("facet_" + facet.id + "_reason", facet.reason);
        }

        Severity severity = Severity::Info;
        if (record.state == EffectObligationState::UnresolvedDebt) {
            severity = record.debtClass == EffectDebtClass::Sticky ? Severity::Medium : Severity::Low;
            ++effectObligationDebtTransitions_;
        } else if (record.state == EffectObligationState::Suspended) {
            severity = Severity::Low;
        } else if (record.state == EffectObligationState::Reconciled &&
                   effectObligations_.find(obligationId) != effectObligations_.end() &&
                   effectObligations_.at(obligationId).debtActive) {
            ++effectObligationResolutionTransitions_;
        }

        addObservation(severity, "effect-obligation",
            "Effect obligation " + record.obligationId + " -> " +
                effectObligationStateName(record.state) + ": " + record.reason,
            std::move(context));
        ++effectObligationTransitions_;
    }

    effectObligations_ = std::move(current);
    effectObligationSignatures_ = std::move(signatures);
}

} // namespace rescue
