#include "rescue/effect_obligation_ledger.hpp"

#include <sstream>
#include <vector>

namespace rescue {

const char* effectDebtClassName(EffectDebtClass debtClass) {
    switch (debtClass) {
        case EffectDebtClass::None: return "none";
        case EffectDebtClass::Soft: return "soft";
        case EffectDebtClass::Sticky: return "sticky";
    }
    return "none";
}

const char* effectObligationStateName(EffectObligationState state) {
    switch (state) {
        case EffectObligationState::Reconciled: return "reconciled";
        case EffectObligationState::Grace: return "grace";
        case EffectObligationState::UnresolvedDebt: return "unresolved-debt";
        case EffectObligationState::Suspended: return "suspended";
    }
    return "suspended";
}

const char* effectObligationFacetStateName(EffectObligationFacetState state) {
    switch (state) {
        case EffectObligationFacetState::Satisfied: return "satisfied";
        case EffectObligationFacetState::Failed: return "failed";
        case EffectObligationFacetState::Unsupported: return "unsupported";
        case EffectObligationFacetState::Indeterminate: return "indeterminate";
        case EffectObligationFacetState::NotApplicable: return "not-applicable";
    }
    return "indeterminate";
}

bool criticalFileIntegrityObligationPath(const std::string& path) {
    // Keep v1 deliberately narrow and aligned with the existing HIGH-severity
    // critical-file set. Expanding this policy surface is a future roadmap choice.
    return path == "/etc/ld.so.preload" || path == "/etc/passwd" ||
           path == "/etc/shadow" || path == "/usr/bin/sudo";
}

EffectObligationInput criticalFileIntegrityObligationInput(
    const std::string& path, const std::string& findingKey, const std::string& findingMessage,
    std::int64_t firstObservedUnixMs, std::int64_t nowUnixMs) {
    EffectObligationInput input;
    input.obligationId = "critical-file-integrity|" + path;
    input.domain = "critical-file-integrity";
    input.effectClass = kCriticalFileIntegrityEffectClass;
    input.effectKey = findingKey;
    input.principal = "writer-unattributed";
    input.effect = findingMessage;
    input.firstObservedUnixMs = firstObservedUnixMs;
    input.lastObservedUnixMs = nowUnixMs;
    // Baseline drift is already an observed completed integrity-state effect. The
    // current observer has no causal writer-attribution plane to await, so there is
    // no artificial grace before sticky unexplainedness debt is recorded.
    input.graceDeadlineUnixMs = firstObservedUnixMs;
    input.effectObserved = true;
    input.assessmentPossible = true;
    input.explanationSatisfied = false;
    input.unresolvedDebtClass = EffectDebtClass::Sticky;
    input.facets.push_back({"critical-file-baseline-expectation", true,
        EffectObligationFacetState::Failed,
        "path=" + path +
            ";baseline_match=false;source=approved-critical-file-baseline;interpretation=" +
            std::string(kCriticalFileIntegrityInterpretation)});
    input.facets.push_back({"critical-file-writer-attribution", true,
        EffectObligationFacetState::Unsupported,
        "current RESCUE telemetry does not establish the causal writer identity, write syscall, "
        "administrator/user intent, authorization, or benignity for this file change"});
    input.facets.push_back({"critical-file-finding-source", false,
        EffectObligationFacetState::Satisfied,
        "finding_key=" + findingKey +
            ";current=true;writer_identity_trusted=false;authorization=not_claimed;benignity=not_claimed"});
    return input;
}

EffectObligationInput unexpectedKernelModuleObligationInput(
    const std::string& module, const std::string& findingKey, const std::string& findingMessage,
    std::int64_t firstObservedUnixMs, std::int64_t nowUnixMs) {
    EffectObligationInput input;
    input.obligationId = "unexpected-kernel-module|" + module;
    input.domain = "kernel-module";
    input.effectClass = kUnexpectedKernelModuleEffectClass;
    input.effectKey = findingKey;
    input.principal = "kernel-control-plane;module-loader=unattributed";
    input.effect = findingMessage;
    input.firstObservedUnixMs = firstObservedUnixMs;
    input.lastObservedUnixMs = nowUnixMs;
    // A current module outside the approved baseline is already a completed kernel-state
    // effect. RESCUE has no causal module-loader attribution plane to await, so v1 adds
    // no artificial reconciliation delay before recording sticky unexplainedness debt.
    input.graceDeadlineUnixMs = firstObservedUnixMs;
    input.effectObserved = true;
    input.assessmentPossible = true;
    input.explanationSatisfied = false;
    input.unresolvedDebtClass = EffectDebtClass::Sticky;
    input.facets.push_back({"module-baseline-expectation", true,
        EffectObligationFacetState::Failed,
        "module=" + module +
            ";baseline_member=false;source=approved-runtime-baseline;interpretation=" +
            std::string(kUnexpectedKernelModuleInterpretation)});
    input.facets.push_back({"module-load-provenance", true,
        EffectObligationFacetState::Unsupported,
        "current RESCUE telemetry does not establish the causal loader identity, module-init call path, "
        "administrator/user intent, or authorization for this kernel module"});
    input.facets.push_back({"module-finding-source", false,
        EffectObligationFacetState::Satisfied,
        "finding_key=" + findingKey +
            ";current=true;authorization=not_claimed;benignity=not_claimed"});
    return input;
}

EffectObligationRecord evaluateEffectObligation(const EffectObligationInput& input,
                                                std::int64_t nowUnixMs) {
    EffectObligationRecord record;
    record.obligationId = input.obligationId;
    record.domain = input.domain;
    record.effectClass = input.effectClass;
    record.effectKey = input.effectKey;
    record.principal = input.principal;
    record.effect = input.effect;
    record.firstObservedUnixMs = input.firstObservedUnixMs;
    record.lastObservedUnixMs = input.lastObservedUnixMs;
    record.graceDeadlineUnixMs = input.graceDeadlineUnixMs;
    record.current = input.current;
    record.facets = input.facets;

    if (!input.effectObserved || !input.assessmentPossible) {
        record.state = EffectObligationState::Suspended;
        record.reason = !input.effectObserved
            ? "effect is no longer current and there is not enough closure evidence to retire the obligation"
            : "effect was observed but the current evidence cannot evaluate the explanation obligation safely";
        return record;
    }

    std::vector<std::string> blockers;
    for (const auto& facet : input.facets) {
        if (!facet.required || facet.state == EffectObligationFacetState::Satisfied ||
            facet.state == EffectObligationFacetState::NotApplicable) {
            continue;
        }
        blockers.push_back(facet.id + "=" + effectObligationFacetStateName(facet.state));
    }

    if (input.explanationSatisfied && blockers.empty()) {
        record.state = EffectObligationState::Reconciled;
        record.reason = "current effect has a defensible explanation tuple under the required observer witnesses";
        return record;
    }

    if (input.graceDeadlineUnixMs > nowUnixMs) {
        record.state = EffectObligationState::Grace;
        record.reason = "effect is awaiting a domain-specific reconciliation grace deadline";
        if (!blockers.empty()) {
            record.reason += "; explanation blockers are already visible but no debt is promoted before the deadline";
        }
        return record;
    }

    record.state = EffectObligationState::UnresolvedDebt;
    record.debtActive = true;
    record.debtClass = input.unresolvedDebtClass == EffectDebtClass::None
        ? EffectDebtClass::Soft : input.unresolvedDebtClass;
    std::ostringstream reason;
    reason << "effect remains unexplained after its reconciliation grace deadline";
    if (!blockers.empty()) {
        reason << "; blocking facets: ";
        for (std::size_t index = 0U; index < blockers.size(); ++index) {
            if (index != 0U) reason << ',';
            reason << blockers[index];
        }
    }
    record.reason = reason.str();
    return record;
}

std::string effectObligationRecordSignature(const EffectObligationRecord& record) {
    std::ostringstream output;
    output << record.obligationId << '|'
           << effectObligationStateName(record.state) << '|'
           << effectDebtClassName(record.debtClass) << '|'
           << (record.debtActive ? "1" : "0") << '|'
           << (record.current ? "1" : "0") << '|'
           << record.principal << '|'
           << record.effect;
    for (const auto& facet : record.facets) {
        output << '|' << facet.id << ':' << (facet.required ? "required" : "context")
               << ':' << effectObligationFacetStateName(facet.state);
    }
    return output.str();
}

} // namespace rescue
