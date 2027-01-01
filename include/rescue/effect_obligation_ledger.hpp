#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace rescue {

inline constexpr std::uint32_t kEffectObligationLedgerSchemaVersion = 1U;
inline constexpr const char* kEffectObligationLedgerModel =
    "effect-obligation-ledger-v1";
inline constexpr const char* kEffectDebtInterpretation =
    "unexplainedness-not-malware-probability";
inline constexpr const char* kEffectObligationAuthorizationInterpretation =
    "observer-reconciliation-not-authorization-or-enforcement";
inline constexpr const char* kUnexpectedListenerEffectClass =
    "unexpected-listener-outside-baseline";
inline constexpr const char* kUnexpectedListenerInterpretation =
    "unexpectedness-not-maliciousness-or-authorization";
inline constexpr const char* kUnexpectedKernelModuleEffectClass =
    "unexpected-kernel-module-outside-baseline";
inline constexpr const char* kUnexpectedKernelModuleInterpretation =
    "unexpected-kernel-state-not-maliciousness-or-authorization";
inline constexpr const char* kCriticalFileIntegrityEffectClass =
    "critical-file-integrity-drift";
inline constexpr const char* kCriticalFileIntegrityInterpretation =
    "critical-file-drift-not-writer-identity-maliciousness-or-authorization";
inline constexpr std::size_t kEffectObligationLedgerMaximumRecords = 4096U;

enum class EffectDebtClass {
    None,
    Soft,
    Sticky
};

const char* effectDebtClassName(EffectDebtClass debtClass);

enum class EffectObligationState {
    Reconciled,
    Grace,
    UnresolvedDebt,
    Suspended
};

const char* effectObligationStateName(EffectObligationState state);

enum class EffectObligationFacetState {
    Satisfied,
    Failed,
    Unsupported,
    Indeterminate,
    NotApplicable
};

const char* effectObligationFacetStateName(EffectObligationFacetState state);

struct EffectObligationFacet {
    std::string id;
    bool required{true};
    EffectObligationFacetState state{EffectObligationFacetState::Indeterminate};
    std::string reason;
};

struct EffectObligationInput {
    std::string obligationId;
    std::string domain;
    std::string effectClass;
    std::string effectKey;
    std::string principal;
    std::string effect;
    std::int64_t firstObservedUnixMs{0};
    std::int64_t lastObservedUnixMs{0};
    std::int64_t graceDeadlineUnixMs{0};
    bool current{true};
    bool effectObserved{true};
    bool assessmentPossible{true};
    bool explanationSatisfied{false};
    EffectDebtClass unresolvedDebtClass{EffectDebtClass::Soft};
    std::vector<EffectObligationFacet> facets;
};

struct EffectObligationRecord {
    std::uint32_t schemaVersion{kEffectObligationLedgerSchemaVersion};
    std::string model{kEffectObligationLedgerModel};
    std::string interpretation{kEffectDebtInterpretation};
    std::string authorizationInterpretation{kEffectObligationAuthorizationInterpretation};
    std::string obligationId;
    std::string domain;
    std::string effectClass;
    std::string effectKey;
    std::string principal;
    std::string effect;
    std::int64_t firstObservedUnixMs{0};
    std::int64_t lastObservedUnixMs{0};
    std::int64_t graceDeadlineUnixMs{0};
    bool current{true};
    bool debtActive{false};
    EffectDebtClass debtClass{EffectDebtClass::None};
    EffectObligationState state{EffectObligationState::Suspended};
    std::string reason;
    std::vector<EffectObligationFacet> facets;
};

bool criticalFileIntegrityObligationPath(const std::string& path);
EffectObligationInput criticalFileIntegrityObligationInput(
    const std::string& path, const std::string& findingKey, const std::string& findingMessage,
    std::int64_t firstObservedUnixMs, std::int64_t nowUnixMs);
EffectObligationInput unexpectedKernelModuleObligationInput(
    const std::string& module, const std::string& findingKey, const std::string& findingMessage,
    std::int64_t firstObservedUnixMs, std::int64_t nowUnixMs);
EffectObligationRecord evaluateEffectObligation(const EffectObligationInput& input,
                                                std::int64_t nowUnixMs);
std::string effectObligationRecordSignature(const EffectObligationRecord& record);

} // namespace rescue
