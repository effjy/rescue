#pragma once

#include "rescue/types.hpp"

#include <string>
#include <vector>

namespace rescue {

enum class BaselineDiffKind { Added, Removed, Changed };

struct BaselineDiffEntry {
    std::string section;
    std::string key;
    BaselineDiffKind kind{BaselineDiffKind::Changed};
    std::string approvedValue;
    std::string currentValue;
};

struct BaselineDiff {
    std::vector<BaselineDiffEntry> entries;
    bool policyOnly{true};

    std::size_t added() const;
    std::size_t removed() const;
    std::size_t changed() const;
};

BaselineDiff compareBaselines(const Baseline& approved, const Baseline& current,
                              bool policyOnly = true);
std::string baselineDiffKindName(BaselineDiffKind kind);
std::string baselineDiffToJson(const BaselineDiff& diff,
                               const std::string& approvedUuid,
                               const std::string& candidateUuid);
std::string baselineDiffToText(const BaselineDiff& diff, std::size_t maximumRows = 200U);

} // namespace rescue
