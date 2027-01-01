#include "rescue/baseline_diff.hpp"

#include <algorithm>
#include <map>
#include <set>
#include <sstream>

namespace rescue {
namespace {

std::string jsonEscape(const std::string& value) {
    std::ostringstream output;
    for (const char rawCharacter : value) {
        const auto character = static_cast<unsigned char>(rawCharacter);
        switch (character) {
            case '"': output << "\\\""; break;
            case '\\': output << "\\\\"; break;
            case '\n': output << "\\n"; break;
            case '\r': output << "\\r"; break;
            case '\t': output << "\\t"; break;
            default:
                if (character < 0x20U) output << '?';
                else output << static_cast<char>(character);
        }
    }
    return output.str();
}

void compareMaps(const std::string& section,
                 const std::map<std::string, std::string>& approved,
                 const std::map<std::string, std::string>& current,
                 std::vector<BaselineDiffEntry>& output) {
    for (const auto& [key, value] : approved) {
        const auto found = current.find(key);
        if (found == current.end()) {
            output.push_back({section, key, BaselineDiffKind::Removed, value, {}});
        } else if (found->second != value) {
            output.push_back({section, key, BaselineDiffKind::Changed, value, found->second});
        }
    }
    for (const auto& [key, value] : current) {
        if (approved.find(key) == approved.end()) {
            output.push_back({section, key, BaselineDiffKind::Added, {}, value});
        }
    }
}

void compareSets(const std::string& section,
                 const std::set<std::string>& approved,
                 const std::set<std::string>& current,
                 std::vector<BaselineDiffEntry>& output) {
    for (const auto& value : approved) {
        if (current.find(value) == current.end()) {
            output.push_back({section, value, BaselineDiffKind::Removed, value, {}});
        }
    }
    for (const auto& value : current) {
        if (approved.find(value) == approved.end()) {
            output.push_back({section, value, BaselineDiffKind::Added, {}, value});
        }
    }
}

} // namespace

std::size_t BaselineDiff::added() const {
    return static_cast<std::size_t>(std::count_if(entries.begin(), entries.end(),
        [](const auto& entry) { return entry.kind == BaselineDiffKind::Added; }));
}
std::size_t BaselineDiff::removed() const {
    return static_cast<std::size_t>(std::count_if(entries.begin(), entries.end(),
        [](const auto& entry) { return entry.kind == BaselineDiffKind::Removed; }));
}
std::size_t BaselineDiff::changed() const {
    return static_cast<std::size_t>(std::count_if(entries.begin(), entries.end(),
        [](const auto& entry) { return entry.kind == BaselineDiffKind::Changed; }));
}

BaselineDiff compareBaselines(const Baseline& approved, const Baseline& current,
                              bool policyOnly) {
    BaselineDiff diff;
    diff.policyOnly = policyOnly;
    compareMaps("persistence_entries", approved.persistenceEntries,
                current.persistenceEntries, diff.entries);
    compareMaps("package_integrity", approved.packageIntegrity,
                current.packageIntegrity, diff.entries);
    if (!policyOnly) {
        compareSets("listeners", approved.listeners, current.listeners, diff.entries);
        compareSets("remote_endpoints", approved.remotes, current.remotes, diff.entries);
        compareSets("kernel_modules", approved.modules, current.modules, diff.entries);
        compareSets("mounts", approved.mounts, current.mounts, diff.entries);
        compareSets("process_executables", approved.processExecutables,
                    current.processExecutables, diff.entries);
        compareMaps("critical_hashes", approved.criticalHashes,
                    current.criticalHashes, diff.entries);
        compareMaps("sysctls", approved.sysctls, current.sysctls, diff.entries);
        if (approved.kernelTaint != current.kernelTaint) {
            diff.entries.push_back({"kernel_taint", "kernel_taint",
                                    BaselineDiffKind::Changed,
                                    std::to_string(approved.kernelTaint),
                                    std::to_string(current.kernelTaint)});
        }
    }
    std::sort(diff.entries.begin(), diff.entries.end(), [](const auto& left, const auto& right) {
        if (left.section != right.section) return left.section < right.section;
        if (left.kind != right.kind) return static_cast<int>(left.kind) < static_cast<int>(right.kind);
        return left.key < right.key;
    });
    return diff;
}

std::string baselineDiffKindName(BaselineDiffKind kind) {
    switch (kind) {
        case BaselineDiffKind::Added: return "added";
        case BaselineDiffKind::Removed: return "removed";
        case BaselineDiffKind::Changed: return "changed";
    }
    return "unknown";
}

std::string baselineDiffToJson(const BaselineDiff& diff,
                               const std::string& approvedUuid,
                               const std::string& candidateUuid) {
    std::ostringstream output;
    output << "{\n  \"format\": \"rescue-baseline-diff\",\n"
           << "  \"schema_version\": 1,\n"
           << "  \"scope\": \"" << (diff.policyOnly ? "signed-policy" : "full-inventory") << "\",\n"
           << "  \"approved_uuid\": \"" << jsonEscape(approvedUuid) << "\",\n"
           << "  \"candidate_uuid\": \"" << jsonEscape(candidateUuid) << "\",\n"
           << "  \"summary\": {\"added\": " << diff.added()
           << ", \"removed\": " << diff.removed()
           << ", \"changed\": " << diff.changed() << "},\n"
           << "  \"entries\": [\n";
    for (std::size_t index = 0; index < diff.entries.size(); ++index) {
        const auto& entry = diff.entries[index];
        output << "    {\"section\": \"" << jsonEscape(entry.section)
               << "\", \"key\": \"" << jsonEscape(entry.key)
               << "\", \"change\": \"" << baselineDiffKindName(entry.kind)
               << "\", \"approved\": \"" << jsonEscape(entry.approvedValue)
               << "\", \"current\": \"" << jsonEscape(entry.currentValue) << "\"}";
        if (index + 1U != diff.entries.size()) output << ',';
        output << '\n';
    }
    output << "  ]\n}\n";
    return output.str();
}

std::string baselineDiffToText(const BaselineDiff& diff, std::size_t maximumRows) {
    std::ostringstream output;
    output << "Scope: " << (diff.policyOnly ? "signed persistence/package policy" : "full inventory")
           << "\nAdded: " << diff.added() << "  Removed: " << diff.removed()
           << "  Changed: " << diff.changed() << '\n';
    const std::size_t shown = std::min(maximumRows, diff.entries.size());
    for (std::size_t index = 0; index < shown; ++index) {
        const auto& entry = diff.entries[index];
        output << "  " << baselineDiffKindName(entry.kind) << " [" << entry.section
               << "] " << entry.key << '\n';
    }
    if (shown < diff.entries.size()) {
        output << "  ... " << (diff.entries.size() - shown) << " more entries; use --output for JSON\n";
    }
    return output.str();
}

} // namespace rescue
