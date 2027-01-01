#pragma once

#include <string>
#include <vector>

namespace rescue {

enum class PersistenceChangeClass {
    Unchanged,
    ContentEquivalentRewrite,
    SecurityRelevantChange,
    IncompleteComparison
};

struct PersistenceChangeAssessment {
    PersistenceChangeClass classification{PersistenceChangeClass::IncompleteComparison};
    std::vector<std::string> changedFields;
    std::string reason;
};

struct PersistencePolicyDecision {
    PersistenceChangeAssessment assessment;
    bool createFinding{true};
    bool emitInformationalObservation{false};
};

PersistenceChangeAssessment assessPersistenceChange(
    const std::string& baselineFingerprint,
    const std::string& currentFingerprint);

PersistencePolicyDecision decidePersistencePolicy(
    const std::string& baselineFingerprint,
    const std::string& currentFingerprint);

const char* persistenceChangeClassName(PersistenceChangeClass classification);
std::string persistenceChangedFieldsText(const PersistenceChangeAssessment& assessment);

} // namespace rescue
