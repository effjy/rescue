#include "rescue/effect_obligation_ledger.hpp"
#include "rescue/observation_health.hpp"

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

    EffectObligationInput explained;
    explained.obligationId = "network-socket|1";
    explained.domain = "network-socket";
    explained.effectClass = "socket-object-and-owner-identity";
    explained.effectKey = "1";
    explained.principal = "pid=10;start=20;epoch=3";
    explained.effect = "tcp connection";
    explained.firstObservedUnixMs = 1000;
    explained.lastObservedUnixMs = 1200;
    explained.graceDeadlineUnixMs = 6000;
    explained.explanationSatisfied = true;
    explained.unresolvedDebtClass = EffectDebtClass::Soft;
    explained.facets = {
        {"socket-object-identity", true, EffectObligationFacetState::Satisfied, "bound"},
        {"socket-ownership", true, EffectObligationFacetState::Satisfied, "coherent"},
        {"execution-provenance-epoch", false, EffectObligationFacetState::Satisfied, "context"}
    };
    const auto reconciled = evaluateEffectObligation(explained, 1200);
    require(reconciled.state == EffectObligationState::Reconciled,
            "satisfied explanation tuple should reconcile the effect");
    require(!reconciled.debtActive && reconciled.debtClass == EffectDebtClass::None,
            "reconciled effect must not carry debt");

    EffectObligationInput grace = explained;
    grace.obligationId = "network-socket|2";
    grace.explanationSatisfied = false;
    grace.facets[1].state = EffectObligationFacetState::Failed;
    const auto pending = evaluateEffectObligation(grace, 2000);
    require(pending.state == EffectObligationState::Grace,
            "unexplained effect before deadline should remain in grace");
    require(!pending.debtActive, "grace must not be promoted to debt early");

    const auto softDebt = evaluateEffectObligation(grace, 7000);
    require(softDebt.state == EffectObligationState::UnresolvedDebt,
            "unexplained effect after deadline should become debt");
    require(softDebt.debtActive && softDebt.debtClass == EffectDebtClass::Soft,
            "network missing explanation should retain soft debt class");

    EffectObligationInput sticky = grace;
    sticky.obligationId = "executable-memory|pid:20";
    sticky.domain = "executable-memory";
    sticky.unresolvedDebtClass = EffectDebtClass::Sticky;
    sticky.graceDeadlineUnixMs = sticky.firstObservedUnixMs;
    const auto stickyDebt = evaluateEffectObligation(sticky, 1200);
    require(stickyDebt.state == EffectObligationState::UnresolvedDebt,
            "expired sticky contradiction should become debt");
    require(stickyDebt.debtClass == EffectDebtClass::Sticky,
            "sticky debt class must be preserved");

    EffectObligationInput impossible = grace;
    impossible.obligationId = "network-socket|3";
    impossible.assessmentPossible = false;
    impossible.graceDeadlineUnixMs = 1000;
    const auto suspended = evaluateEffectObligation(impossible, 7000);
    require(suspended.state == EffectObligationState::Suspended,
            "unevaluable effect must be suspended rather than converted into debt/guilt");
    require(!suspended.debtActive, "suspended observation must not manufacture entity debt");

    EffectObligationRecord changedEffect = reconciled;
    const std::string originalSignature = effectObligationRecordSignature(changedEffect);
    changedEffect.effect = "tcp connection with changed effect detail";
    require(effectObligationRecordSignature(changedEffect) != originalSignature,
            "effect-detail change must rotate the transition signature");

    require(kEffectObligationLedgerMaximumRecords == 4096U,
            "effect obligation ledger bound drifted");

    ProcessEventBatch processHealth;
    processHealth.available = true;
    processHealth.subscribed = true;
    processHealth.ringEvictions = 183639U;
    require(processEventLossTotal(processHealth, 0U) == 0U,
            "bounded process-ring turnover must not be classified as event loss");
    require(processEventStreamHealthy(processHealth, 0U),
            "bounded process-ring turnover alone must not make the stream unhealthy");

    // Exact 0.7.7a field shape: droppedEvents already aggregates the four
    // kernel sequence gaps, so component counters must not be added again.
    processHealth.ringEvictions = 141050U;
    processHealth.kernelSequenceGaps = 4U;
    processHealth.droppedEvents = 4U;
    require(processEventLossTotal(processHealth, 0U) == 4U &&
                !processEventStreamHealthy(processHealth, 0U),
            "four aggregate process losses must report exactly four, not eight or ring turnover");
    require(processEventLossTotal(processHealth, 3U) == 7U,
            "client cursor loss must be added exactly once to aggregate process loss");

    NetworkEventBatch networkHealth;
    networkHealth.available = true;
    networkHealth.subscribed = true;
    networkHealth.ringEvictions = 5593U;
    require(networkEventLossTotal(networkHealth, 0U) == 0U,
            "bounded network-ring turnover must not be classified as event loss");
    networkHealth.kernelOverruns = 3U;
    networkHealth.droppedEvents = 3U;
    require(networkEventLossTotal(networkHealth, 0U) == 3U,
            "aggregate network loss must not double-count kernel overruns");
    require(networkEventLossTotal(networkHealth, 2U) == 5U,
            "client cursor loss must be added exactly once to aggregate network loss");

    ExecutableMemoryProvenanceSnapshot memoryObservation;
    memoryObservation.memoryCoverageComplete = true;
    memoryObservation.boundedOmitted = 0U;
    require(executableMemoryObservationComplete(memoryObservation),
            "complete executable-memory observation should be assessable");
    memoryObservation.memoryCoverageComplete = false;
    require(!executableMemoryObservationComplete(memoryObservation),
            "indeterminate executable-memory coverage must suspend assessment");
    memoryObservation.memoryCoverageComplete = true;
    memoryObservation.boundedOmitted = 1U;
    require(!executableMemoryObservationComplete(memoryObservation),
            "bounded executable-memory omissions must suspend assessment");

    EffectObligationInput unexpectedListener = explained;
    unexpectedListener.obligationId = "unexpected-listener|tcp 127.0.0.1:45123";
    unexpectedListener.domain = "network-listener";
    unexpectedListener.effectClass = kUnexpectedListenerEffectClass;
    unexpectedListener.effectKey = "listener:tcp 127.0.0.1:45123";
    unexpectedListener.effect = "New listening socket outside baseline: tcp 127.0.0.1:45123";
    unexpectedListener.firstObservedUnixMs = 1000;
    unexpectedListener.lastObservedUnixMs = 2000;
    unexpectedListener.graceDeadlineUnixMs = 6000;
    unexpectedListener.explanationSatisfied = false;
    unexpectedListener.unresolvedDebtClass = EffectDebtClass::Soft;
    unexpectedListener.facets = {
        {"listener-baseline-expectation", true, EffectObligationFacetState::Failed,
         "baseline_member=false"},
        {"socket-object-identity", true, EffectObligationFacetState::Satisfied, "bound"},
        {"socket-ownership", true, EffectObligationFacetState::Satisfied, "coherent"}
    };
    const auto unexpectedGrace = evaluateEffectObligation(unexpectedListener, 2000);
    require(unexpectedGrace.state == EffectObligationState::Grace &&
                !unexpectedGrace.debtActive,
            "unexpected listener must receive its bounded reconciliation grace window");
    const auto unexpectedDebt = evaluateEffectObligation(unexpectedListener, 7000);
    require(unexpectedDebt.state == EffectObligationState::UnresolvedDebt &&
                unexpectedDebt.debtActive &&
                unexpectedDebt.debtClass == EffectDebtClass::Soft,
            "unexpected listener must become soft unexplainedness debt after grace");
    require(unexpectedDebt.reason.find("listener-baseline-expectation=failed") != std::string::npos,
            "unexpected listener debt must preserve the failed baseline-expectation facet");

    EffectObligationInput degradedUnexpectedListener = unexpectedListener;
    degradedUnexpectedListener.assessmentPossible = false;
    const auto unexpectedSuspended = evaluateEffectObligation(degradedUnexpectedListener, 7000);
    require(unexpectedSuspended.state == EffectObligationState::Suspended &&
                !unexpectedSuspended.debtActive,
            "degraded unexpected-listener observation must suspend rather than manufacture debt");

    const auto unexpectedModuleInput = unexpectedKernelModuleObligationInput(
        "rescue_fixture", "module:rescue_fixture",
        "Kernel module loaded outside baseline: rescue_fixture", 9000, 9000);
    require(unexpectedModuleInput.domain == "kernel-module" &&
                unexpectedModuleInput.effectClass == kUnexpectedKernelModuleEffectClass &&
                unexpectedModuleInput.effectKey == "module:rescue_fixture",
            "unexpected kernel-module helper must preserve exact source identity");
    require(unexpectedModuleInput.graceDeadlineUnixMs == 9000 &&
                unexpectedModuleInput.unresolvedDebtClass == EffectDebtClass::Sticky,
            "unexpected kernel module must use immediate sticky unexplainedness semantics");
    require(unexpectedModuleInput.facets.size() == 3U &&
                unexpectedModuleInput.facets[0].id == "module-baseline-expectation" &&
                unexpectedModuleInput.facets[0].state == EffectObligationFacetState::Failed &&
                unexpectedModuleInput.facets[1].id == "module-load-provenance" &&
                unexpectedModuleInput.facets[1].state == EffectObligationFacetState::Unsupported,
            "unexpected kernel module must preserve failed baseline and unsupported provenance facets");
    const auto unexpectedModuleDebt = evaluateEffectObligation(unexpectedModuleInput, 9000);
    require(unexpectedModuleDebt.state == EffectObligationState::UnresolvedDebt &&
                unexpectedModuleDebt.debtActive &&
                unexpectedModuleDebt.debtClass == EffectDebtClass::Sticky,
            "outside-baseline kernel module must become sticky unexplainedness debt immediately");
    require(unexpectedModuleDebt.reason.find("module-baseline-expectation=failed") != std::string::npos &&
                unexpectedModuleDebt.reason.find("module-load-provenance=unsupported") != std::string::npos,
            "kernel-module debt must preserve both explanation blockers");

    require(criticalFileIntegrityObligationPath("/etc/ld.so.preload") &&
                criticalFileIntegrityObligationPath("/etc/passwd") &&
                criticalFileIntegrityObligationPath("/etc/shadow") &&
                criticalFileIntegrityObligationPath("/usr/bin/sudo"),
            "critical-file obligation scope must retain the four selected HIGH-severity paths");
    require(!criticalFileIntegrityObligationPath("/etc/group") &&
                !criticalFileIntegrityObligationPath("/etc/ssh/sshd_config"),
            "critical-file obligation v1 must not silently expand to medium-severity file findings");
    const auto criticalFileInput = criticalFileIntegrityObligationInput(
        "/etc/ld.so.preload", "file:/etc/ld.so.preload",
        "Critical file changed since baseline: /etc/ld.so.preload", 11000, 11000);
    require(criticalFileInput.domain == "critical-file-integrity" &&
                criticalFileInput.effectClass == kCriticalFileIntegrityEffectClass &&
                criticalFileInput.effectKey == "file:/etc/ld.so.preload" &&
                criticalFileInput.principal == "writer-unattributed",
            "critical-file helper must preserve exact source identity without inventing a writer");
    require(criticalFileInput.graceDeadlineUnixMs == 11000 &&
                criticalFileInput.unresolvedDebtClass == EffectDebtClass::Sticky,
            "critical-file baseline drift must use immediate sticky unexplainedness semantics");
    require(criticalFileInput.facets.size() == 3U &&
                criticalFileInput.facets[0].id == "critical-file-baseline-expectation" &&
                criticalFileInput.facets[0].state == EffectObligationFacetState::Failed &&
                criticalFileInput.facets[1].id == "critical-file-writer-attribution" &&
                criticalFileInput.facets[1].state == EffectObligationFacetState::Unsupported,
            "critical-file obligation must preserve failed baseline and unsupported writer facets");
    const auto criticalFileDebt = evaluateEffectObligation(criticalFileInput, 11000);
    require(criticalFileDebt.state == EffectObligationState::UnresolvedDebt &&
                criticalFileDebt.debtActive &&
                criticalFileDebt.debtClass == EffectDebtClass::Sticky,
            "selected critical-file drift must become sticky unexplainedness debt immediately");
    require(criticalFileDebt.reason.find("critical-file-baseline-expectation=failed") != std::string::npos &&
                criticalFileDebt.reason.find("critical-file-writer-attribution=unsupported") != std::string::npos,
            "critical-file debt must retain both explanation blockers");

    require(std::string(kEffectObligationLedgerModel) == "effect-obligation-ledger-v1",
            "effect obligation model drifted");
    require(std::string(kEffectDebtInterpretation) ==
                "unexplainedness-not-malware-probability",
            "effect debt interpretation drifted");
    require(std::string(kEffectObligationAuthorizationInterpretation) ==
                "observer-reconciliation-not-authorization-or-enforcement",
            "effect obligation authorization boundary drifted");
    require(std::string(kUnexpectedListenerEffectClass) ==
                "unexpected-listener-outside-baseline",
            "unexpected listener effect-class contract drifted");
    require(std::string(kUnexpectedListenerInterpretation) ==
                "unexpectedness-not-maliciousness-or-authorization",
            "unexpected listener interpretation drifted");
    require(std::string(kUnexpectedKernelModuleEffectClass) ==
                "unexpected-kernel-module-outside-baseline",
            "unexpected kernel-module effect-class contract drifted");
    require(std::string(kUnexpectedKernelModuleInterpretation) ==
                "unexpected-kernel-state-not-maliciousness-or-authorization",
            "unexpected kernel-module interpretation drifted");
    require(std::string(kCriticalFileIntegrityEffectClass) ==
                "critical-file-integrity-drift",
            "critical-file integrity effect-class contract drifted");
    require(std::string(kCriticalFileIntegrityInterpretation) ==
                "critical-file-drift-not-writer-identity-maliciousness-or-authorization",
            "critical-file integrity interpretation drifted");

    std::cout << "Effect Obligation Ledger tests passed.\n";
    return 0;
}
